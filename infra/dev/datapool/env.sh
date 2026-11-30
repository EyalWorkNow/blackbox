# Sourced by the DEV-ONLY datapool scripts: container prefix and loopback ports,
# overridable so several stacks can run side by side.
: "${BB_POOL_DPOP:=disabled-dev-only}" "${BB_POOL_PREFIX:=bb-pool}" "${BB_POOL_PG_PORT:=18210}" "${BB_POOL_KC_PORT:=18220}" "${BB_POOL_API_PORT:=18230}"
export BB_POOL_DPOP BB_POOL_PREFIX BB_POOL_PG_PORT BB_POOL_KC_PORT BB_POOL_API_PORT
BB_POOL_ISSUER="http://127.0.0.1:$BB_POOL_KC_PORT/realms/blackbox"
