# rotator: rotate the DB engine root credential and overwrite the upstream
# bearer secrets. Cannot read any secret or credential. Provision appends one
# create/update path per registry KV secret (never a wildcard).
path "database/rotate-root/+" {
  capabilities = ["update"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
