# rotator: rotate the DB engine root credential and overwrite the upstream
# bearer secrets. Cannot read any secret or credential.
path "database/rotate-root/+" {
  capabilities = ["update"]
}
path "kv/data/+/+" {
  capabilities = ["create", "update"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
