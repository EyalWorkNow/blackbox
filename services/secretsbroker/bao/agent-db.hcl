# agent-db: a db.query token reaches exactly one DB role. JWT_MOUNT_ACCESSOR is
# replaced at provisioning time with the auth/jwt-agent mount accessor.
# Metadata keys come from signed JWT claims (claim_mappings). There is no KV
# path in this policy, so a kv claim on an agent-db token reaches nothing.
path "database/creds/{{identity.entity.aliases.JWT_MOUNT_ACCESSOR.metadata.tenant}}.{{identity.entity.aliases.JWT_MOUNT_ACCESSOR.metadata.agent}}.{{identity.entity.aliases.JWT_MOUNT_ACCESSOR.metadata.db}}" {
  capabilities = ["read"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
