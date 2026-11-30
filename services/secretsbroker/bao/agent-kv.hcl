# agent-kv: an http.call token reaches exactly one KV secret of its tenant.
# JWT_MOUNT_ACCESSOR is replaced at provisioning time with the auth/jwt-agent
# mount accessor. There is no database path in this policy, so a db claim on
# an agent-kv token reaches nothing.
path "kv/data/{{identity.entity.aliases.JWT_MOUNT_ACCESSOR.metadata.tenant}}/{{identity.entity.aliases.JWT_MOUNT_ACCESSOR.metadata.kv}}" {
  capabilities = ["read"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
