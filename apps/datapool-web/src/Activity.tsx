import { api } from "./api";
import { Empty, ErrorBox, fmtDate, Loading, Notice, Section, useAction, useLoad } from "./ui";

function download(name: string, type: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function Activity() {
  const events = useLoad(() => api.audit(200), []);
  const act = useAction();
  const exp = async (format: "csv" | "json") => {
    const body = await act.run(() => api.auditExport(format), `Audit events exported as ${format.toUpperCase()}.`);
    if (body !== undefined) download(`audit-events.${format}`, format === "csv" ? "text/csv" : "application/json", body);
  };
  return (
    <>
      <h1>Activity history</h1>
      <Section title="Export">
        <p className="muted">Exports hold identifiers and decision codes only (no document contents, emails or tokens), for this company only.</p>
        <div className="actions">
          <button type="button" disabled={act.busy} onClick={() => void exp("csv")}>
            Export CSV
          </button>
          <button type="button" disabled={act.busy} onClick={() => void exp("json")}>
            Export JSON
          </button>
        </div>
        <ErrorBox error={act.error} />
        {act.notice && <Notice text={act.notice} />}
      </Section>
      <Section title="Recent events">
        {events.loading && <Loading what="Loading activity" />}
        <ErrorBox error={events.error} onRetry={events.reload} />
        {events.data && events.data.items.length === 0 && <Empty>No activity recorded yet.</Empty>}
        {events.data && events.data.items.length > 0 && (
          <table>
            <caption className="sr-only">Audit events, newest first</caption>
            <thead>
              <tr>
                <th scope="col">When</th>
                <th scope="col">Action</th>
                <th scope="col">Decision</th>
                <th scope="col">Actor</th>
                <th scope="col">Target</th>
              </tr>
            </thead>
            <tbody>
              {events.data.items.map((e) => (
                <tr key={e.event_id}>
                  <td>{fmtDate(e.occurred_at)}</td>
                  <td>{e.action}</td>
                  <td>
                    {e.decision}
                    {e.reason_code ? ` (${e.reason_code})` : ""}
                  </td>
                  <td>
                    {e.actor.type} {e.actor.id.slice(0, 8)}
                  </td>
                  <td>
                    {e.target.type} {e.target.id.slice(0, 8)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
    </>
  );
}
