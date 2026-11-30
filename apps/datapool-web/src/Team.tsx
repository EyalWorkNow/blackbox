import { useState, type FormEvent } from "react";
import { api, type Membership } from "./api";
import { ConfirmButton, Empty, ErrorBox, Field, Loading, NotAvailable, Notice, Section, useAction, useLoad } from "./ui";

export function Team({ me }: { me: Membership }) {
  const members = useLoad(() => api.members(), []);
  const act = useAction();
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState("member");
  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (await act.run(() => api.addMember(code.trim(), role, name.trim()), `${name.trim()} added as ${role}.`)) {
      setCode("");
      setName("");
      members.reload();
    }
  };
  const removable = (m: { membership_id: string; role: string; status: string }) =>
    m.status === "active" && m.membership_id !== me.membership_id && m.role !== "owner" && (m.role !== "admin" || me.role === "owner");
  return (
    <>
      <h1>Team</h1>
      <Section title="People in this company">
        {members.loading && <Loading what="Loading team" />}
        <ErrorBox error={members.error} onRetry={members.reload} />
        {members.data && members.data.items.length === 0 && <Empty>No members.</Empty>}
        {members.data && members.data.items.length > 0 && (
          <table>
            <caption className="sr-only">Members</caption>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Role</th>
                <th scope="col">Status</th>
                <th scope="col">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {members.data.items.map((m) => (
                <tr key={m.membership_id}>
                  <td>
                    {m.display_name || m.membership_id.slice(0, 8)}
                    {m.membership_id === me.membership_id && " (you)"}
                  </td>
                  <td>{m.role}</td>
                  <td>{m.status}</td>
                  <td>
                    {removable(m) && (
                      <ConfirmButton
                        label="Remove"
                        confirm={`Remove ${m.display_name || "this person"} permanently? They lose all access and cannot be re-added.`}
                        disabled={act.busy}
                        onConfirm={async () => (await act.run(() => api.removeMember(m.membership_id), "Member removed.")) && members.reload()}
                      />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <NotAvailable what="Changing a role" why="Roles are set when a person is added; the API has no role-change path yet (identity provisioning, IAM)." />
      </Section>
      <Section title="Add a team member">
        <p className="muted">
          Ask the person to sign in and open <a href="#/account">My account</a>; they send you their account code. Invitation by email for team members is not
          available yet (investors are invited from a room).
        </p>
        <form onSubmit={add}>
          <Field label="Account code">{(id) => <input id={id} value={code} onChange={(e) => setCode(e.target.value)} required maxLength={2048} autoComplete="off" spellCheck={false} />}</Field>
          <Field label="Display name">{(id) => <input id={id} value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} />}</Field>
          <Field label="Role">
            {(id) => (
              <select id={id} value={role} onChange={(e) => setRole(e.target.value)}>
                <option value="member">Member — registers documents, sees own and granted documents</option>
                <option value="auditor">Auditor — sees the activity history only</option>
                {me.role === "owner" && <option value="admin">Admin — manages everything except owners</option>}
              </select>
            )}
          </Field>
          <ErrorBox error={act.error} />
          {act.notice && <Notice text={act.notice} />}
          <button type="submit" disabled={act.busy || !code.trim() || !name.trim()}>
            Add member
          </button>
        </form>
      </Section>
    </>
  );
}
