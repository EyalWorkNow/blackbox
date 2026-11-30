# agent-op: one token reaches exactly one secret. JWT_MOUNT_ACCESSOR is
# replaced at provisioning time with the auth/jwt mount accessor. Metadata
# keys come from signed JWT claims (claim_mappings). A template that cannot be
# rendered (claim absent) drops that path, so a db-scoped token has no kv path
# and vice versa.
path "database/creds/{{identity.entity.aliases.JWT_MOUNT_ACCESSOR.metadata.tenant}}.{{identity.entity.aliases.JWT_MOUNT_ACCESSOR.metadata.agent}}.{{identity.entity.aliases.JWT_MOUNT_ACCESSOR.metadata.db}}" {
  capabilities = ["read"]
}
path "kv/data/{{identity.entity.aliases.JWT_MOUNT_ACCESSOR.metadata.tenant}}/{{identity.entity.aliases.JWT_MOUNT_ACCESSOR.metadata.kv}}" {
  capabilities = ["read"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
