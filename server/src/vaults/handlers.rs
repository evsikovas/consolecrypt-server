// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alexander Evsikov <i@evsikov.net>

//! `/v1/vaults/*` handlers.

use super::access::{require_access_key, require_trusted_with_key, VaultAccess};
use super::envelopes::{self, Visibility};
use crate::audit::{AuditEvent, AuditType};
use crate::auth::AuthContext;
use crate::config::Limit;
use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::extract::{ApiJson, ApiJsonOrDefault, ApiPath, ClientIp};
use crate::state::AppState;
use crate::util::enum_str;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use cc_protocol::envelopes::{KeyEnvelope, RecipientType};
use cc_protocol::limits;
use cc_protocol::vaults::{
    CancelVaultDeletionRequest, CreateEnvelopeRequest, CreateVaultRequest, DeleteEnvelopeRequest,
    DeleteVaultRequest, ListEnvelopesResponse, ListVaultsResponse, VaultInfo, VaultRole,
    VaultState,
};
use cc_protocol::{EnvelopeId, ErrorCode, ProtocolVersion, VaultId};
use uuid::Uuid;

/// `POST /v1/vaults` → `201 VaultInfo`. The calling device becomes trusted.
pub async fn create_vault(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<CreateVaultRequest>,
) -> AppResult<(StatusCode, Json<VaultInfo>)> {
    if state.config.require_email_verification && !auth.email_verified {
        return Err(AppError::new(
            ErrorCode::EmailNotVerified,
            "verify your email address before creating a vault",
        ));
    }
    if req.vault_id.as_uuid().is_nil() {
        return Err(AppError::bad_request("invalid vault_id"));
    }
    if req.vault_access_key.len() != limits::VAULT_ACCESS_KEY_LEN {
        return Err(AppError::bad_request("vault_access_key must be 32 bytes"));
    }
    envelopes::validate(&req.password_envelope, RecipientType::Password)?;
    envelopes::validate(&req.recovery_envelope, RecipientType::Recovery)?;
    envelopes::validate(&req.device_envelope, RecipientType::Device)?;
    if req.device_envelope.recipient_id != Some(auth.device_id.into()) {
        return Err(AppError::bad_request(
            "device_envelope must be addressed to the calling device",
        ));
    }

    let verifier = crypto::vault_access_key_verifier(req.vault_access_key.as_slice());
    let mut tx = state.db.begin().await?;
    // Serialise this account's vault creations so the quota check is exact.
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
        .bind(Uuid::from(auth.user_id))
        .execute(&mut *tx)
        .await?;
    crate::compatibility::check(&mut *tx, auth.user_id, auth.client_version).await?;
    let owned: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM vaults
          WHERE owner_user_id = $1 AND state <> 'deleted' AND kind = 'personal'",
    )
    .bind(Uuid::from(auth.user_id))
    .fetch_one(&mut *tx)
    .await?;
    if owned >= state.config.max_vaults_per_account {
        return Err(
            AppError::forbidden("vault limit reached for this account").with_details(
                serde_json::json!({
                    "reason": "vault_limit",
                    "limit": state.config.max_vaults_per_account,
                }),
            ),
        );
    }
    let created: Option<(time::OffsetDateTime, Uuid)> = sqlx::query_as(
        "INSERT INTO vaults (id, owner_user_id, access_key_verifier, created_by_device_id)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (id) DO NOTHING
         RETURNING created_at, epoch",
    )
    .bind(Uuid::from(req.vault_id))
    .bind(Uuid::from(auth.user_id))
    .bind(&verifier[..])
    .bind(Uuid::from(auth.device_id))
    .fetch_optional(&mut *tx)
    .await?;
    let Some((created_at, epoch)) = created else {
        return Err(AppError::already_exists(
            "vault_id",
            "a vault with this id already exists",
        ));
    };
    sqlx::query("INSERT INTO vault_members (vault_id, user_id, role) VALUES ($1, $2, 'owner')")
        .bind(Uuid::from(req.vault_id))
        .bind(Uuid::from(auth.user_id))
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO vault_sequences (vault_id, last_sequence) VALUES ($1, 0)")
        .bind(Uuid::from(req.vault_id))
        .execute(&mut *tx)
        .await?;
    for env in [
        &req.password_envelope,
        &req.recovery_envelope,
        &req.device_envelope,
    ] {
        envelopes::store(&mut tx, req.vault_id, env, auth.device_id, "replaced").await?;
    }
    AuditEvent::new(AuditType::VaultCreated)
        .user(auth.user_id)
        .device(auth.device_id)
        .target(req.vault_id)
        .ip(ip)
        .record(&mut *tx)
        .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(VaultInfo {
            vault_id: req.vault_id,
            owner_user_id: auth.user_id,
            role: VaultRole::Owner,
            state: VaultState::Active,
            created_at: created_at.into(),
            updated_at: created_at.into(),
            latest_sequence: 0,
            caller_trusted: true,
            deletion_scheduled_at: None,
            epoch: Some(epoch),
        }),
    ))
}

#[derive(sqlx::FromRow)]
struct VaultListRow {
    id: Uuid,
    owner_user_id: Uuid,
    role: String,
    state: String,
    created_at: time::OffsetDateTime,
    updated_at: time::OffsetDateTime,
    deletion_scheduled_at: Option<time::OffsetDateTime>,
    last_sequence: i64,
    trusted: bool,
    epoch: Uuid,
}

/// `GET /v1/vaults` → vaults the account is a member of (not deleted).
pub async fn list_vaults(
    State(state): State<AppState>,
    auth: AuthContext,
) -> AppResult<Json<ListVaultsResponse>> {
    let bootstrap = crate::compatibility::is_quarantined(&state.db, auth.user_id).await?;
    let rows: Vec<VaultListRow> = sqlx::query_as(
        "SELECT v.id, v.owner_user_id, m.role, v.state, v.created_at, v.updated_at,
                v.deletion_scheduled_at, v.epoch, s.last_sequence,
                EXISTS (SELECT 1 FROM vault_key_envelopes e
                         WHERE e.vault_id = v.id AND e.recipient_type = 'device'
                           AND e.recipient_id = $2 AND e.revoked_at IS NULL) AS trusted
           FROM vault_members m
           JOIN vaults v ON v.id = m.vault_id
           JOIN vault_sequences s ON s.vault_id = v.id
          WHERE m.user_id = $1 AND m.revoked_at IS NULL AND v.state <> 'deleted'
            AND v.kind = 'personal' AND (NOT $3 OR v.owner_user_id=$1)
          ORDER BY v.created_at, v.id",
    )
    .bind(Uuid::from(auth.user_id))
    .bind(Uuid::from(auth.device_id))
    .bind(bootstrap)
    .fetch_all(&state.db)
    .await?;
    let vaults = rows
        .into_iter()
        .map(|r| {
            Ok(VaultInfo {
                vault_id: r.id.into(),
                owner_user_id: r.owner_user_id.into(),
                role: crate::util::parse_enum(&r.role)?,
                state: crate::util::parse_enum(&r.state)?,
                created_at: r.created_at.into(),
                updated_at: r.updated_at.into(),
                latest_sequence: r.last_sequence,
                caller_trusted: r.trusted,
                deletion_scheduled_at: r.deletion_scheduled_at.map(Into::into),
                epoch: Some(r.epoch),
            })
        })
        .collect::<AppResult<Vec<_>>>()?;
    Ok(Json(ListVaultsResponse { vaults }))
}

/// `GET /v1/vaults/{vault_id}` → `VaultInfo` (member).
pub async fn get_vault(
    State(state): State<AppState>,
    auth: AuthContext,
    ApiPath(vault_id): ApiPath<VaultId>,
) -> AppResult<Json<VaultInfo>> {
    let access = VaultAccess::load(&state.db, &auth, vault_id).await?;
    Ok(Json(access.info()))
}

/// The calling client speaks protocol 1.13 or later (pending deletion).
fn knows_pending_deletion(headers: &HeaderMap) -> bool {
    headers
        .get(cc_protocol::version::HEADER_PROTOCOL_VERSION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<ProtocolVersion>().ok())
        .is_some_and(|v| v.major == 1 && v.minor >= 13)
}

/// Marks a vault deleted (soft delete; the retention job purges it) and
/// rejects pending trust requests that only concerned deleted vaults.
pub(crate) async fn mark_deleted(conn: &mut sqlx::PgConnection, vault_id: Uuid) -> AppResult<()> {
    sqlx::query(
        "UPDATE vaults SET state = 'deleted', deleted_at = now(), updated_at = now(),
                deletion_scheduled_at = NULL
          WHERE id = $1 AND state <> 'deleted'",
    )
    .bind(vault_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE device_requests SET status = 'rejected', decided_at = now()
          WHERE status = 'pending'
            AND id IN (SELECT request_id FROM device_request_vaults WHERE vault_id = $1)
            AND NOT EXISTS (SELECT 1 FROM device_request_vaults rv
                             JOIN vaults v ON v.id = rv.vault_id
                            WHERE rv.request_id = device_requests.id AND v.state <> 'deleted')",
    )
    .bind(vault_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// `DELETE /v1/vaults/{vault_id}`: owner + K(V). From a trusted device →
/// `204`, soft delete (the retention job purges the ciphertext). From an
/// untrusted device of a 1.13 client → `202` + `VaultInfo`: `pending_deletion`
/// for `VAULT_DELETION_GRACE_DAYS` unless a trusted device cancels; older
/// clients get `403` there as before.
pub async fn delete_vault(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ApiPath(vault_id): ApiPath<VaultId>,
    ApiJsonOrDefault(req): ApiJsonOrDefault<DeleteVaultRequest>,
) -> AppResult<(StatusCode, Json<Option<VaultInfo>>)> {
    let vak = req
        .vault_access_key
        .ok_or_else(|| AppError::bad_request("vault_access_key is required"))?;
    let access = VaultAccess::load(&state.db, &auth, vault_id).await?;
    if !access.trusted && !knows_pending_deletion(&headers) {
        access.require_trusted()?;
    }
    require_access_key(
        &state,
        &auth,
        ip,
        &access,
        &vak,
        AuditType::VaultProofFailed,
    )
    .await?;
    if access.role != VaultRole::Owner {
        return Err(AppError::forbidden("only the owner can delete a vault"));
    }
    let mut tx = state.db.begin().await?;
    crate::compatibility::lock_account(&mut tx, access.owner_user_id).await?;
    crate::compatibility::check_vault(&mut *tx, vault_id, auth.client_version).await?;
    if access.trusted {
        mark_deleted(&mut tx, Uuid::from(vault_id)).await?;
        AuditEvent::new(AuditType::VaultDeleted)
            .user(auth.user_id)
            .device(auth.device_id)
            .target(vault_id)
            .ip(ip)
            .record(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok((StatusCode::NO_CONTENT, Json(None)));
    }
    // A second request keeps the first schedule (it cannot postpone it).
    sqlx::query(
        "UPDATE vaults SET state = 'pending_deletion', updated_at = now(),
                deletion_scheduled_at = now() + make_interval(days => $2)
          WHERE id = $1 AND state = 'active'",
    )
    .bind(Uuid::from(vault_id))
    .bind(cc_protocol::vaults::VAULT_DELETION_GRACE_DAYS as i32)
    .execute(&mut *tx)
    .await?;
    AuditEvent::new(AuditType::VaultDeletionScheduled)
        .user(auth.user_id)
        .device(auth.device_id)
        .target(vault_id)
        .ip(ip)
        .record(&mut *tx)
        .await?;
    tx.commit().await?;
    let access = VaultAccess::load(&state.db, &auth, vault_id).await?;
    Ok((StatusCode::ACCEPTED, Json(Some(access.info()))))
}

/// `POST /v1/vaults/{vault_id}/deletion/cancel` → `VaultInfo` (protocol
/// 1.13): owner, trusted device + K(V); the vault is active again.
pub async fn cancel_vault_deletion(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    ApiPath(vault_id): ApiPath<VaultId>,
    ApiJson(req): ApiJson<CancelVaultDeletionRequest>,
) -> AppResult<Json<VaultInfo>> {
    let access =
        require_trusted_with_key(&state, &auth, ip, vault_id, &req.vault_access_key).await?;
    if access.role != VaultRole::Owner {
        return Err(AppError::forbidden("only the owner can cancel a deletion"));
    }
    let mut tx = state.db.begin().await?;
    crate::compatibility::lock_account(&mut tx, access.owner_user_id).await?;
    crate::compatibility::check_vault(&mut *tx, vault_id, auth.client_version).await?;
    let cancelled = sqlx::query(
        "UPDATE vaults SET state = 'active', deletion_scheduled_at = NULL, updated_at = now()
          WHERE id = $1 AND state = 'pending_deletion'",
    )
    .bind(Uuid::from(vault_id))
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if cancelled == 0 {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "the vault has no pending deletion",
        ));
    }
    AuditEvent::new(AuditType::VaultDeletionCancelled)
        .user(auth.user_id)
        .device(auth.device_id)
        .target(vault_id)
        .ip(ip)
        .record(&mut *tx)
        .await?;
    tx.commit().await?;
    let access = VaultAccess::load(&state.db, &auth, vault_id).await?;
    Ok(Json(access.info()))
}

/// `GET /v1/vaults/{vault_id}/envelopes`: trusted → all live envelopes;
/// untrusted member → password + recovery + own device envelope, metered by
/// device protection (`429 envelope_rate_limited`).
pub async fn list_envelopes(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    ApiPath(vault_id): ApiPath<VaultId>,
) -> AppResult<Json<ListEnvelopesResponse>> {
    let access = VaultAccess::load(&state.db, &auth, vault_id).await?;
    let visibility = if access.trusted {
        Visibility::All
    } else {
        Visibility::UnlockMaterial {
            device_id: auth.device_id,
        }
    };
    let envelopes = envelopes::list_live(&state.db, vault_id, visibility).await?;
    if !access.trusted
        && envelopes.iter().any(|e| {
            matches!(
                e.recipient_type,
                RecipientType::Password | RecipientType::Recovery
            )
        })
    {
        crate::devices::protection::meter_unlock_material(
            &state,
            &auth,
            ip,
            vault_id,
            "vault_envelopes",
        )
        .await?;
    }
    Ok(Json(ListEnvelopesResponse { envelopes }))
}

/// `POST /v1/vaults/{vault_id}/envelopes` → `201 KeyEnvelope`. T(V) + K(V).
/// For re-keying the caller's own device envelope and (Team Vault) `user`
/// envelopes of current members. Other devices are added via approve;
/// password/recovery via the replace endpoints.
pub async fn create_envelope(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    ApiPath(vault_id): ApiPath<VaultId>,
    ApiJson(req): ApiJson<CreateEnvelopeRequest>,
) -> AppResult<(StatusCode, Json<KeyEnvelope>)> {
    let env = &req.envelope;
    match env.recipient_type {
        RecipientType::Device => {
            envelopes::validate(env, RecipientType::Device)?;
            if env.recipient_id != Some(auth.device_id.into()) {
                return Err(AppError::bad_request(
                    "device envelopes for other devices are added via /v1/devices/{id}/approve",
                ));
            }
        }
        RecipientType::User => envelopes::validate(env, RecipientType::User)?,
        RecipientType::Password | RecipientType::Recovery => return Err(AppError::bad_request(
            "password/recovery envelopes are replaced via /v1/recovery/vault/*-envelope/replace",
        )),
        RecipientType::OrganizationFuture => {
            return Err(AppError::bad_request("recipient type not supported"))
        }
    }
    let access =
        require_trusted_with_key(&state, &auth, ip, vault_id, &req.vault_access_key).await?;
    // Every member of a Team Vault holds T(V) + K(V), whatever their role, so
    // here they only re-key their own envelopes: other members' envelopes
    // come only with a signed membership log entry (AddMember / RotateKey).
    if access.is_team
        && env.recipient_type == RecipientType::User
        && env.recipient_id != Some(auth.user_id.into())
    {
        return Err(AppError::forbidden(
            "team members' envelopes are written with the membership log",
        ));
    }

    let mut tx = state.db.begin().await?;
    crate::compatibility::lock_account(&mut tx, auth.user_id).await?;
    crate::compatibility::check(&mut *tx, auth.user_id, auth.client_version).await?;
    if env.recipient_type == RecipientType::Device {
        crate::compatibility::check_device(&mut tx, auth.user_id, auth.device_id).await?;
    }
    if env.recipient_type == RecipientType::User {
        let member: Option<(Uuid,)> = sqlx::query_as(
            "SELECT user_id FROM vault_members
              WHERE vault_id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(Uuid::from(vault_id))
        .bind(env.recipient_id)
        .fetch_optional(&mut *tx)
        .await?;
        if member.is_none() {
            return Err(AppError::bad_request(
                "user envelopes can only be addressed to vault members",
            ));
        }
    }
    let stored = envelopes::store(&mut tx, vault_id, env, auth.device_id, "replaced").await?;
    AuditEvent::new(AuditType::EnvelopeCreated)
        .user(auth.user_id)
        .device(auth.device_id)
        .target(stored.envelope_id)
        .ip(ip)
        .meta(serde_json::json!({
            "vault_id": vault_id,
            "recipient_type": enum_str(&env.recipient_type),
        }))
        .record(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(stored)))
}

/// `DELETE /v1/vaults/{vault_id}/envelopes/{envelope_id}` → `204`. T(V) + K(V);
/// only device/user envelopes (password/recovery can only be replaced).
pub async fn delete_envelope(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    ApiPath((vault_id, envelope_id)): ApiPath<(VaultId, EnvelopeId)>,
    ApiJson(req): ApiJson<DeleteEnvelopeRequest>,
) -> AppResult<StatusCode> {
    let access =
        require_trusted_with_key(&state, &auth, ip, vault_id, &req.vault_access_key).await?;
    let mut tx = state.db.begin().await?;
    let found: Option<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT recipient_type, recipient_id FROM vault_key_envelopes
          WHERE id = $1 AND vault_id = $2 AND revoked_at IS NULL
          FOR UPDATE",
    )
    .bind(Uuid::from(envelope_id))
    .bind(Uuid::from(vault_id))
    .fetch_optional(&mut *tx)
    .await?;
    let (recipient_type, recipient_id) = found.ok_or_else(AppError::not_found)?;
    if matches!(recipient_type.as_str(), "password" | "recovery") {
        return Err(AppError::bad_request(
            "the password/recovery envelope cannot be deleted; replace it instead",
        ));
    }
    // Team Vault: a member removes only their own user or device envelope;
    // cutting another member off goes through RemoveMember in the log.
    if access.is_team {
        let own = match recipient_type.as_str() {
            "user" => recipient_id == Some(auth.user_id.into()),
            "device" => recipient_id == Some(auth.device_id.into()),
            _ => false,
        };
        if !own {
            return Err(AppError::forbidden(
                "team members remove only their own envelopes",
            ));
        }
    }
    sqlx::query(
        "UPDATE vault_key_envelopes SET revoked_at = now(), revoke_reason = 'deleted' WHERE id = $1",
    )
    .bind(Uuid::from(envelope_id))
    .execute(&mut *tx)
    .await?;
    AuditEvent::new(AuditType::EnvelopeDeleted)
        .user(auth.user_id)
        .device(auth.device_id)
        .target(envelope_id)
        .ip(ip)
        .meta(serde_json::json!({ "vault_id": vault_id, "recipient_type": recipient_type }))
        .record(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(sqlx::FromRow)]
struct CommitmentRow {
    device_id: Uuid,
    commitment: Vec<u8>,
    issued_at: i64,
    signature: Vec<u8>,
}

/// `PUT /v1/vaults/{vault_id}/key-commitments` → `204` (protocol 1.11). A
/// device trusted for the vault publishes the key commitment it pinned,
/// signed with its own device key. One record per (vault, device). The
/// server only checks the signature against the registered key; the
/// commitment itself is opaque to it.
pub async fn put_key_commitment(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    ApiPath(vault_id): ApiPath<VaultId>,
    ApiJson(req): ApiJson<cc_protocol::vaults::VaultKeyCommitment>,
) -> AppResult<StatusCode> {
    if req.device_id != auth.device_id {
        return Err(AppError::forbidden(
            "a device can only publish its own key commitment",
        ));
    }
    let commitment = <[u8; 32]>::try_from(req.commitment.as_slice())
        .map_err(|_| AppError::bad_request("commitment must be 32 bytes"))?;
    if req.signature.len() != limits::ED25519_SIGNATURE_LEN {
        return Err(AppError::bad_request("invalid signature"));
    }
    if time::OffsetDateTime::now_utc()
        .unix_timestamp()
        .abs_diff(req.issued_at)
        > limits::MAX_SIGNATURE_SKEW_SECONDS as u64
    {
        return Err(AppError::invalid_proof(
            "issued_at is outside the allowed clock skew",
        ));
    }
    // Per-account key verification limit (S2): approval intents and
    // key-commitment records share `verification_account`.
    state
        .rate
        .account(&state, Limit::VerificationAccount, auth.user_id)
        .await?;
    let access = VaultAccess::load(&state.db, &auth, vault_id).await?;
    access.require_trusted()?;
    let signing_key: Vec<u8> = sqlx::query_scalar(
        "SELECT signing_public_key FROM devices WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(Uuid::from(auth.device_id))
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(AppError::unauthorized)?;
    let message = cc_protocol::canonical::vault_key_commitment_message(
        vault_id,
        &commitment,
        auth.device_id,
        req.issued_at,
    );
    if !crypto::verify_ed25519(&signing_key, &message, req.signature.as_slice()) {
        return Err(AppError::invalid_proof("invalid key commitment signature"));
    }
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO vault_key_commitments (vault_id, device_id, commitment, issued_at, signature)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (vault_id, device_id) DO UPDATE
            SET commitment = EXCLUDED.commitment, issued_at = EXCLUDED.issued_at,
                signature = EXCLUDED.signature, updated_at = now()
          WHERE vault_key_commitments.issued_at <= EXCLUDED.issued_at",
    )
    .bind(Uuid::from(vault_id))
    .bind(Uuid::from(auth.device_id))
    .bind(&commitment[..])
    .bind(req.issued_at)
    .bind(req.signature.as_slice())
    .execute(&mut *tx)
    .await?;
    AuditEvent::new(AuditType::VaultKeyCommitment)
        .user(auth.user_id)
        .device(auth.device_id)
        .target(vault_id)
        .ip(ip)
        .record(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/vaults/{vault_id}/key-commitments` (protocol 1.11): the records
/// of the vault's non-revoked devices; any active device of a member.
pub async fn list_key_commitments(
    State(state): State<AppState>,
    auth: AuthContext,
    ApiPath(vault_id): ApiPath<VaultId>,
) -> AppResult<Json<cc_protocol::vaults::VaultKeyCommitmentsResponse>> {
    VaultAccess::load(&state.db, &auth, vault_id).await?;
    let rows: Vec<CommitmentRow> = sqlx::query_as(
        "SELECT c.device_id, c.commitment, c.issued_at, c.signature
           FROM vault_key_commitments c
           JOIN devices d ON d.id = c.device_id AND d.revoked_at IS NULL
          WHERE c.vault_id = $1
          ORDER BY c.device_id",
    )
    .bind(Uuid::from(vault_id))
    .fetch_all(&state.db)
    .await?;
    Ok(Json(cc_protocol::vaults::VaultKeyCommitmentsResponse {
        commitments: rows
            .into_iter()
            .map(|r| cc_protocol::vaults::VaultKeyCommitment {
                device_id: r.device_id.into(),
                commitment: r.commitment.into(),
                issued_at: r.issued_at,
                signature: r.signature.into(),
            })
            .collect(),
    }))
}
