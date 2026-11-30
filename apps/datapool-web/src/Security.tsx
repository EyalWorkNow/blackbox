import { useState, type FormEvent } from "react";
import { api, type Device, type DeviceState, type Membership, type Workspace } from "./api";
import { accessToken, dpopProof } from "./auth";
import { Badge, Button, Dialog, EmptyState, PageHeader, Table, useToast } from "./ds";
import { ErrorBox, Field, fmtDate, Loading, NotAvailable, Section, useAction, useLoad } from "./ui";

// Security administration console. Owners/admins act; auditors read. Every
// action is a backend route that enforces the role itself.
export function Security({ me }: { me: Membership }) {
  const admin = me.role === "owner" || me.role === "admin";
  return (
    <>
      <PageHeader title="Security administration" description="System health, devices, policies, agent controls and audit integrity for this company." />
      <Health />
      {admin && <EncryptedUploads owner={me.role === "owner"} />}
      {admin && <Devices />}
      {admin && <Policies />}
      {admin && <KillSwitch />}
      <AgentAudit />
      <Section title="Other controls">
        <NotAvailable what="Secret access approvals" why="The secrets broker runs as a separate service without a control-API route; approvals happen in the broker's own flow." />
        <NotAvailable what="Approving agent capability requests" why="Approvals are signed with an approver's device key (Ed25519) outside the browser; the browser never holds approver keys." />
        <NotAvailable what="Tenant offboarding and policy editing" why="These are privileged operations outside this application." />
      </Section>
    </>
  );
}

function Health() {
  const ov = useLoad(() => api.overview(), []);
  const hz = useLoad(() => api.health(), []);
  const o = ov.data;
  return (
    <Section title="System health">
      {(ov.loading || hz.loading) && <Loading what="Checking" />}
      <ErrorBox error={ov.error ?? hz.error} onRetry={() => (ov.reload(), hz.reload())} />
      {o && (
        <dl className="meta">
          <dt>Control API</dt>
          <dd>{hz.data?.status === "ok" ? <Badge tone="ok">up</Badge> : <Badge tone="bad">unreachable</Badge>}</dd>
          <dt>Authorization state</dt>
          <dd>{o.authz_ready ? <Badge tone="ok">reconciled with the revocation ledger</Badge> : <Badge tone="bad">not reconciled — requests fail closed</Badge>}</dd>
          <dt>Rollback anchor</dt>
          <dd>
            {o.rollback_anchor === "ok" ? (
              <Badge tone="ok">verified checkpoint</Badge>
            ) : o.rollback_anchor === "disabled-dev-only" || o.rollback_anchor === "not_configured" ? (
              <Badge tone="warn">{o.rollback_anchor === "disabled-dev-only" ? "disabled (development only)" : "not configured"}</Badge>
            ) : (
              <Badge tone="bad">{o.rollback_anchor} — decisions deny</Badge>
            )}
          </dd>
          <dt>Company</dt>
          <dd>
            {o.tenant.slug} ({o.tenant.state}); bin period {Math.round(o.tenant.tombstone_retention_seconds / 86400)} days
          </dd>
          <dt>Members</dt>
          <dd>
            {o.counts.members_active ?? 0} active, {o.counts.members_removed ?? 0} removed
          </dd>
          <dt>Devices</dt>
          <dd>
            {o.counts.devices_pending ?? 0} pending, {o.counts.devices_approved ?? 0} approved, {o.counts.devices_revoked ?? 0} revoked
          </dd>
          <dt>Agent supervisor</dt>
          <dd>
            kill switch {o.supervisor.kill_switch ? "configured" : "not configured"}; audit chain {o.supervisor.audit_chain ? "configured" : "not configured"}
          </dd>
          <dt>Checked</dt>
          <dd>{fmtDate(o.checked_at)}</dd>
        </dl>
      )}
    </Section>
  );
}

function Devices() {
  const [after, setAfter] = useState<string | undefined>(undefined);
  const list = useLoad(() => api.devices(after), [after]);
  const act = useAction();
  const toast = useToast();
  const [pending, setPending] = useState<{ id: string; state: DeviceState } | null>(null);
  const htu = list.data?.admin_htu ?? null;
  // The device authority verifies YOUR sign-in: this browser signs a proof for
  // the gateway address of exactly this device and state, with the same key as
  // the session; the server only relays it.
  const change = async () => {
    const p = pending;
    setPending(null);
    const token = accessToken();
    if (!p || !htu || !token) return;
    const proof = await dpopProof("POST", `${htu}/${p.id}/state/${p.state}`, token);
    if (await act.run(() => api.setDeviceState(p.id, p.state, proof))) {
      toast(`Device ${p.id.slice(0, 8)}: ${p.state}.`);
      list.reload();
    }
  };
  return (
    <Section title="Devices">
      <p className="muted">Devices are enrolled from the desktop application. The state shown is the effective one (database and revocation ledger agree).</p>
      {list.loading && <Loading what="Loading devices" />}
      <ErrorBox error={list.error} onRetry={list.reload} />
      {list.data && list.data.items.length === 0 && <EmptyState title="No devices enrolled yet." />}
      {list.data && list.data.items.length > 0 && (
        <Table
          caption="Devices"
          rows={list.data.items}
          rowKey={(d) => d.id}
          columns={[
            { key: "who", header: "Member", cell: (d) => d.membership_id.slice(0, 8) },
            { key: "key", header: "Key thumbprint", cell: (d) => <code title={d.key_thumbprint}>{d.key_thumbprint}</code> },
            { key: "state", header: "State", cell: (d) => <Badge tone={d.state === "approved" ? "ok" : d.state === "revoked" ? "bad" : "warn"}>{d.state}</Badge> },
            ...(htu
              ? [{
                  key: "act",
                  header: "Actions",
                  cell: (d: Device) => (
                    <span className="inline">
                      {(["approved", "suspended", "revoked"] as const)
                        .filter((st) => st !== d.state && d.state !== "revoked")
                        .map((st) => (
                          <Button key={st} variant={st === "revoked" ? "danger" : undefined} disabled={act.busy} onClick={() => setPending({ id: d.id, state: st })}>
                            {st === "approved" ? "Approve" : st === "suspended" ? "Suspend" : "Revoke"}
                          </Button>
                        ))}
                    </span>
                  ),
                }]
              : []),
          ]}
        />
      )}
      {list.data?.next_after && (
        <p className="muted">
          The list is truncated: more devices may exist.{" "}
          <Button onClick={() => setAfter(list.data!.next_after)}>Show next page</Button>
        </p>
      )}
      {after && <Button onClick={() => setAfter(undefined)}>Back to the first page</Button>}
      {list.data && !htu && (
        <NotAvailable
          what="Approving, suspending or revoking a device here"
          why="This deployment has no device relay configured; use the BLACKBOX admin tool (mutually authenticated admin client plus your sign-in)."
        />
      )}
      <ErrorBox error={act.error} />
      <Dialog open={pending !== null} title="Change the device state?" onClose={() => setPending(null)}>
        <p>
          Device {pending?.id.slice(0, 8)} becomes <strong>{pending?.state}</strong>. Compare the key thumbprint with the one the desktop application shows. The device
          authority checks your sign-in and records you as the approver; you cannot approve your own device.
        </p>
        <div className="actions">
          <Button variant={pending?.state === "revoked" ? "danger" : undefined} onClick={() => void change()}>
            Confirm
          </Button>
          <Button onClick={() => setPending(null)}>Cancel</Button>
        </div>
      </Dialog>
    </Section>
  );
}

function EncryptedUploads({ owner }: { owner: boolean }) {
  const list = useLoad(() => api.workspaces(), []);
  const act = useAction();
  const toast = useToast();
  const [pending, setPending] = useState<Workspace | null>(null);
  const next = (w: Workspace) => (w.ingestion_mode === "opaque" ? "scanned" : "opaque");
  const run = async () => {
    const w = pending;
    setPending(null);
    if (w && (await act.run(() => api.setIngestionMode(w.id, next(w))))) {
      toast(`${w.name}: ${next(w) === "opaque" ? "encrypted uploads enabled" : "server scanning restored"}.`);
      list.reload();
    }
  };
  return (
    <Section title="Encrypted uploads (desktop)">
      <p className="muted">
        With encrypted uploads, the BLACKBOX desktop application encrypts each new document version on the user&apos;s computer before upload. The server then
        stores ciphertext it cannot read, so it can only check the file&apos;s structure, not scan its content. Only an owner can change this, with a recent
        sign-in using an authenticator.
      </p>
      {list.loading && <Loading what="Loading workspaces" />}
      <ErrorBox error={list.error} onRetry={list.reload} />
      {list.data && (
        <Table
          caption="Workspaces"
          rows={list.data.items}
          rowKey={(w) => w.id}
          columns={[
            { key: "n", header: "Workspace", cell: (w) => w.name },
            { key: "m", header: "Uploads", cell: (w) => (w.ingestion_mode === "opaque" ? <Badge tone="ok">encrypted (desktop)</Badge> : <Badge>scanned by the server</Badge>) },
            ...(owner
              ? [{
                  key: "a",
                  header: "Change",
                  cell: (w: Workspace) => (
                    <Button disabled={act.busy} onClick={() => setPending(w)}>
                      {w.ingestion_mode === "opaque" ? "Return to server scanning" : "Enable encrypted uploads"}
                    </Button>
                  ),
                }]
              : []),
          ]}
        />
      )}
      {!owner && <p className="muted">Only an owner can change the upload mode.</p>}
      <ErrorBox error={act.error} />
      <Dialog open={pending !== null} title={pending && next(pending) === "opaque" ? "Enable encrypted uploads?" : "Return to server scanning?"} onClose={() => setPending(null)}>
        {pending && next(pending) === "opaque" ? (
          <p>New versions in “{pending.name}” can then be uploaded encrypted from the desktop application. The server will not be able to scan their content.</p>
        ) : (
          <p>New versions in “{pending?.name}” must be scannable again. Encrypted versions already published stay available; this is refused while an encrypted upload is in progress.</p>
        )}
        <div className="actions">
          <Button onClick={() => void run()}>Confirm</Button>
          <Button onClick={() => setPending(null)}>Cancel</Button>
        </div>
      </Dialog>
    </Section>
  );
}

function Policies() {
  const list = useLoad(() => api.policies(), []);
  return (
    <Section title="Document access policies">
      {list.loading && <Loading what="Loading policies" />}
      <ErrorBox error={list.error} onRetry={list.reload} />
      {list.data && list.data.items.length === 0 && <EmptyState title="No policies defined.">Access is governed by roles and per-document grants.</EmptyState>}
      {list.data && list.data.items.length > 0 && (
        <Table caption="Policies" rows={list.data.items} rowKey={(p) => p.id} columns={[
          { key: "n", header: "Name", cell: (p) => p.name },
          { key: "v", header: "Version", cell: (p) => p.version },
        ]} />
      )}
    </Section>
  );
}

function KillSwitch() {
  const [subject, setSubject] = useState("");
  const [confirm, setConfirm] = useState(false);
  const act = useAction();
  const toast = useToast();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setConfirm(true);
  };
  const run = async () => {
    setConfirm(false);
    const s = subject.trim();
    if (await act.run(() => api.kill(s))) toast(`Kill switch engaged for ${s || "every agent of this company"}.`);
  };
  return (
    <Section title="Agent kill switch">
      <p className="muted">Stops every agent capability at once: all later checks by the Supervisor are denied until an operator lifts the switch. Requires a recent sign-in with your authenticator.</p>
      <form onSubmit={submit} className="inline">
        <Field label="Agent subject (empty = all agents of this company)">
          {(id) => <input id={id} value={subject} onChange={(e) => setSubject(e.target.value)} maxLength={200} pattern="[A-Za-z0-9._:@/\-]{1,200}" />}
        </Field>
        <Button type="submit" variant="danger" disabled={act.busy}>
          Engage kill switch
        </Button>
      </form>
      <NotAvailable what="Lifting the kill switch" why="An operator lifts it with the Supervisor's own admin tooling; this application can only engage it." />
      <ErrorBox error={act.error} />
      <Dialog open={confirm} title="Engage the kill switch?" onClose={() => setConfirm(false)}>
        <p>Running agents lose every capability immediately. Scope: {subject.trim() || "all agents of this company"}. Your identity is recorded in the Supervisor's audit chain.</p>
        <div className="actions">
          <Button variant="danger" onClick={() => void run()}>
            Confirm
          </Button>
          <Button onClick={() => setConfirm(false)}>Cancel</Button>
        </div>
      </Dialog>
    </Section>
  );
}

function AgentAudit() {
  const a = useLoad(() => api.agentAudit(), []);
  return (
    <Section title="Agent audit chain">
      {a.loading && <Loading what="Verifying the audit chain" />}
      <ErrorBox error={a.error} onRetry={a.reload} />
      {a.data && !a.data.configured && (
        <p>
          <Badge tone="warn">not configured</Badge> This deployment has no Supervisor audit role (operator setting BLACKBOX_SUP_AUDIT_DSN), so there is
          no agent audit chain to verify. This is a configuration state, not an outage.
        </p>
      )}
      {a.data && a.data.configured && (
        <>
          <p>
            {a.data.verified ? <Badge tone="ok">chain verified</Badge> : <Badge tone="bad">verification FAILED</Badge>} {a.data.entries} entries
            {a.data.head && (
              <span className="muted">
                {" "}
                — head {a.data.head.seq}:{a.data.head.hash.slice(0, 16)}…
              </span>
            )}
          </p>
          <p className="muted">Verified without an external anchor: truncation of the newest entries is not detectable here.</p>
          {a.data.recent.length === 0 ? (
            <EmptyState title="No agent activity recorded." />
          ) : (
            <Table caption="Recent agent audit events" rows={a.data.recent} rowKey={(e) => String(e.seq)} columns={[
              { key: "s", header: "#", cell: (e) => e.seq },
              { key: "k", header: "Event", cell: (e) => e.kind },
              { key: "a", header: "Agent", cell: (e) => e.subject || "—" },
              { key: "t", header: "When", cell: (e) => fmtDate(e.at) },
            ]} />
          )}
          <Button onClick={a.reload}>Verify again</Button>
        </>
      )}
    </Section>
  );
}
