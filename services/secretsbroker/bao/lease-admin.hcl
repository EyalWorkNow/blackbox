# lease-admin: revoke and disable only. Cannot read secrets, mint credentials,
# create entities, or change entity policies/metadata, and can only set
# disabled=true (never re-enable).
path "auth/token/revoke-accessor" {
  capabilities = ["update"]
}
path "sys/leases/revoke-prefix/database/creds/*" {
  capabilities = ["update", "sudo"]
}
# Read-by-name only to learn the entity id (entities are pre-created by
# provisioning). Updating by name would create missing entities; updating by
# id cannot.
path "identity/entity/name/*" {
  capabilities = ["read"]
}
path "identity/entity/id/*" {
  capabilities = ["update"]
  allowed_parameters = {
    "disabled" = [true]
  }
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
