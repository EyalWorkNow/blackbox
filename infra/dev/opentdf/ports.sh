# Sourced by up.sh/down.sh/demo.sh. Names and ports of one enterprise-slice stack; override to
# run several stacks side by side, e.g. BB_ENT_NAME=bb-b BB_ENT_PORT_BASE=562 (ports 562xx).
# Defaults are unchanged: bb-ent, 181xx.
BB_ENT_NAME=${BB_ENT_NAME:-bb-ent}
BB_ENT_PORT_BASE=${BB_ENT_PORT_BASE:-181}
case "$BB_ENT_NAME" in *[!a-z0-9-]*|'') echo "BB_ENT_NAME must be [a-z0-9-]+" >&2; exit 2;; esac
case "$BB_ENT_PORT_BASE" in [1-5][0-9][0-9]) ;; *) echo "BB_ENT_PORT_BASE must be 100..599" >&2; exit 2;; esac
export BB_ENT_NAME BB_ENT_PORT_BASE
export BB_ENT_GW_PORT=${BB_ENT_PORT_BASE}00 BB_ENT_KAS_PORT=${BB_ENT_PORT_BASE}01 BB_ENT_CTL_PORT=${BB_ENT_PORT_BASE}02 \
  BB_ENT_DB_PORT=${BB_ENT_PORT_BASE}03 BB_ENT_CAP_PORT=${BB_ENT_PORT_BASE}04 BB_ENT_WORM_PORT=${BB_ENT_PORT_BASE}05 BB_ENT_KC_PORT=${BB_ENT_PORT_BASE}80 BB_ENT_KCM_PORT=${BB_ENT_PORT_BASE}81
# Host ports Keycloak and the gateway are PUBLISHED on (default: their own ports). make demo-up publishes them
# elsewhere and puts a TLS front with a name-constrained CA on the logical ports (infra/dev/full).
export BB_ENT_KC_PUBLISH_PORT=${BB_ENT_KC_PUBLISH_PORT:-$BB_ENT_KC_PORT} BB_ENT_GW_PUBLISH_PORT=${BB_ENT_GW_PUBLISH_PORT:-$BB_ENT_GW_PORT}
