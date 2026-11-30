import { useState, type FormEvent } from "react";
import { api, type Device, type Membership } from "./api";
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
            <Badge tone="warn">not wired in this deployment</Badge>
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
            kill switch {o.supervisor.kill_switch ? "connected" : "not configured"}; audit chain {o.supervisor.audit_chain ? "connected" : "not configured"}
          </dd>
          <dt>Checked</dt>
          <dd>{fmtDate(o.checked_at)}</dd>
        </dl>
      )}
    </Section>
  );
}

function Devices() {
  const list = useLoad(() => api.devices(), []);
  const act = useAction();
  const toast = useToast();
  const set = async (d: Device, state: string) => {
    if (await act.run(() => api.setDevice(d.id, state))) {
      toast(`Device ${state}.`);
      list.reload();
    }
  };
  return (
    <Section title="Devices">
      <p className="muted">Devices are enrolled from the desktop application. Approve, suspend or revoke them here; revocation is final and recorded in the revocation ledger.</p>
      {list.loading && <Loading what="Loading devices" />}
      <ErrorBox error={list.error ?? act.error} onRetry={list.reload} />
      {list.data && list.data.items.length === 0 && <EmptyState title="No devices enrolled yet." />}
      {list.data && list.data.items.length > 0 && (
        <Table
          caption="Devices"
          rows={list.data.items}
          rowKey={(d) => d.id}
          columns={[
            { key: "who", header: "Member", cell: (d) => d.display_name || d.membership_id.slice(0, 8) },
            { key: "key", header: "Key", cell: (d) => d.key_assurance },
            { key: "state", header: "State", cell: (d) => <Badge tone={d.state === "approved" ? "ok" : d.state === "revoked" ? "bad" : "warn"}>{d.state}</Badge> },
            {
              key: "act",
              header: "Actions",
              cell: (d) =>
                d.state === "revoked" ? (
                  <span className="muted">final</span>
                ) : (
                  <span className="actions">
                    {d.state !== "approved" && (
                      <Button disabled={act.busy} onClick={() => void set(d, "approved")}>
                        Approve
                      </Button>
                    )}
                    {d.state === "approved" && (
                      <Button disabled={act.busy} onClick={() => void set(d, "suspended")}>
                        Suspend
                      </Button>
                    )}
                    <Button variant="danger" disabled={act.busy} onClick={() => void set(d, "revoked")}>
                      Revoke device
                    </Button>
                  </span>
                ),
            },
          ]}
        />
      )}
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
  const [confirm, setConfirm] = useState<null | "kill" | "unkill">(null);
  const act = useAction();
  const toast = useToast();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setConfirm("kill");
  };
  const run = async (kind: "kill" | "unkill") => {
    setConfirm(null);
    const s = subject.trim();
    if (await act.run(() => (kind === "kill" ? api.kill(s) : api.unkill(s)))) {
      toast(kind === "kill" ? `Kill switch engaged for ${s || "every agent of this company"}.` : `Kill switch lifted for ${s || "this company"}.`);
    }
  };
  return (
    <Section title="Agent kill switch">
      <p className="muted">Stops every agent capability at once: all later checks by the Supervisor are denied until the switch is lifted.</p>
      <form onSubmit={submit} className="inline">
        <Field label="Agent subject (empty = all agents of this company)">
          {(id) => <input id={id} value={subject} onChange={(e) => setSubject(e.target.value)} maxLength={200} pattern="[A-Za-z0-9._:@/\-]{1,200}" />}
        </Field>
        <Button type="submit" variant="danger" disabled={act.busy}>
          Engage kill switch
        </Button>
        <Button disabled={act.busy} onClick={() => setConfirm("unkill")}>
          Lift kill switch
        </Button>
      </form>
      <ErrorBox error={act.error} />
      <Dialog open={confirm !== null} title={confirm === "kill" ? "Engage the kill switch?" : "Lift the kill switch?"} onClose={() => setConfirm(null)}>
        <p>{confirm === "kill" ? "Running agents lose every capability immediately." : "Agents can be issued capabilities again."} Scope: {subject.trim() || "all agents of this company"}.</p>
        <div className="actions">
          <Button variant="danger" onClick={() => void run(confirm ?? "kill")}>
            Confirm
          </Button>
          <Button onClick={() => setConfirm(null)}>Cancel</Button>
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
      {a.data && (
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
