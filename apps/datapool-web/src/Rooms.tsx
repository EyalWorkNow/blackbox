import { useState, type FormEvent } from "react";
import { api, type Invitation, type Membership, type Room } from "./api";
import { downloadBlob } from "./Documents";
import { ConfirmButton, Empty, ErrorBox, Field, fmtDate, Loading, NotAvailable, Notice, Section, useAction, useLoad } from "./ui";

const isAdmin = (m: Membership) => m.role === "owner" || m.role === "admin";

export function Rooms({ me, roomId }: { me: Membership; roomId?: string }) {
  if (roomId) return isAdmin(me) ? <AdminRoom id={roomId} /> : <GuestRoom id={roomId} />;
  return <RoomList me={me} />;
}

function RoomList({ me }: { me: Membership }) {
  const admin = isAdmin(me);
  const rooms = useLoad(() => api.rooms(), []);
  const ws = useLoad(() => (admin ? api.workspaces() : Promise.resolve({ items: [] })), [admin]);
  const act = useAction();
  const [name, setName] = useState("");
  const [tpl, setTpl] = useState("investor_standard");
  const [nda, setNda] = useState(true);
  const create = async (e: FormEvent) => {
    e.preventDefault();
    const w = ws.data?.items[0]?.id;
    if (!w) return;
    const r = await act.run(() => api.createRoom(w, name.trim(), tpl, nda), `Room “${name.trim()}” created.`);
    if (r) {
      setName("");
      rooms.reload();
    }
  };
  return (
    <>
      <h1>{admin ? "Investor data rooms" : "Your data rooms"}</h1>
      <Section title="Rooms">
        {rooms.loading && <Loading what="Loading rooms" />}
        <ErrorBox error={rooms.error} onRetry={rooms.reload} />
        {rooms.data && rooms.data.items.length === 0 && (
          <Empty>{admin ? "No rooms yet. Create one below." : "No room is shared with you right now. If you expected one, your access may have ended."}</Empty>
        )}
        {rooms.data && rooms.data.items.length > 0 && (
          <ul className="list">
            {rooms.data.items.map((r) => (
              <li key={r.id}>
                <a href={`#/rooms/${r.id}`}>{r.name}</a> <span className="badge">{r.state}</span>
                {r.published_version && <span className="muted"> published version {r.published_version.seq}</span>}
              </li>
            ))}
          </ul>
        )}
      </Section>
      {admin && (
        <Section title="Create a room">
          <form onSubmit={create}>
            <Field label="Room name">{(id) => <input id={id} value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} />}</Field>
            <Field label="Template">
              {(id) => (
                <select id={id} value={tpl} onChange={(e) => setTpl(e.target.value)}>
                  <option value="investor_standard">Investor standard (company, financial, legal, IP, product, team)</option>
                  <option value="empty">Empty</option>
                </select>
              )}
            </Field>
            <Field label="Guests must accept an NDA">{(id) => <input id={id} type="checkbox" checked={nda} onChange={(e) => setNda(e.target.checked)} />}</Field>
            <ErrorBox error={act.error} />
            {act.notice && <Notice text={act.notice} />}
            <button type="submit" disabled={act.busy || !name.trim() || !ws.data?.items.length}>
              Create room
            </button>
            <ErrorBox error={ws.error} onRetry={ws.reload} />
          </form>
        </Section>
      )}
    </>
  );
}

function folderName(r: Room | null, id: string) {
  return r?.folders.find((f) => f.id === id)?.name ?? "—";
}

function AdminRoom({ id }: { id: string }) {
  const room = useLoad(() => api.room(id), [id]);
  const draft = useLoad(() => api.roomDocuments(id, "draft").catch(() => null), [id]);
  const published = useLoad(() => api.roomDocuments(id, "published").catch(() => null), [id]);
  const assets = useLoad(() => api.assets({}), []);
  const act = useAction();
  const [asset, setAsset] = useState("");
  const [folder, setFolder] = useState("");
  const r = room.data;
  const reloadAll = () => (room.reload(), draft.reload(), published.reload());
  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (await act.run(() => api.addRoomDocument(id, asset, folder), "Document added to the draft.")) {
      setAsset("");
      reloadAll();
    }
  };
  return (
    <>
      <p>
        <a href="#/rooms">← All rooms</a>
      </p>
      {room.loading && <Loading what="Loading room" />}
      <ErrorBox error={room.error} onRetry={room.reload} />
      {r && (
        <>
          <h1>{r.name}</h1>
          <p>
            <span className="badge">{r.state}</span> {r.nda_required ? "Guests must accept an NDA." : "No NDA required."}
          </p>
          <ErrorBox error={act.error} />
          {act.notice && <Notice text={act.notice} />}
          <Section title="Versions">
            <p>
              Published: {r.published_version ? `version ${r.published_version.seq}, ${fmtDate(r.published_version.published_at)}` : "never — guests see nothing yet"}.
              {r.draft_version ? ` Draft: version ${r.draft_version.seq} (only admins see it).` : " No unpublished changes."}
            </p>
            <p className="muted">Guests only ever see the latest published version. Published versions cannot be changed; edits go into a new draft.</p>
            <button type="button" disabled={act.busy || !r.draft_version || r.state === "closed"} onClick={async () => (await act.run(() => api.publish(id), "Draft published.")) && reloadAll()}>
              Publish draft
            </button>
          </Section>
          <Section title="Draft documents">
            {draft.loading && <Loading />}
            {draft.data === null && !draft.loading && <Empty>No draft. Adding a document starts a new draft from the published version.</Empty>}
            {draft.data && draft.data.items.length === 0 && <Empty>The draft has no documents yet.</Empty>}
            {draft.data && draft.data.items.length > 0 && (
              <ul className="list">
                {draft.data.items.map((d) => (
                  <li key={d.asset_id}>
                    {d.name} <span className="muted">in {folderName(r, d.folder_id)}</span>{" "}
                    <button type="button" disabled={act.busy} onClick={async () => (await act.run(() => api.removeRoomDocument(id, d.asset_id), "Removed from the draft.")) && reloadAll()}>
                      Remove from draft
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <form onSubmit={add} className="inline">
              <Field label="Document">
                {(fid) => (
                  <select id={fid} value={asset} onChange={(e) => setAsset(e.target.value)} required>
                    <option value="">Choose a document…</option>
                    {(assets.data?.items ?? [])
                      .filter((a) => a.lifecycle === "active")
                      .map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name}
                        </option>
                      ))}
                  </select>
                )}
              </Field>
              <Field label="Room folder">
                {(fid) => (
                  <select id={fid} value={folder} onChange={(e) => setFolder(e.target.value)} required>
                    <option value="">Choose a folder…</option>
                    {r.folders.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.name}
                      </option>
                    ))}
                  </select>
                )}
              </Field>
              <button type="submit" disabled={act.busy || !asset || !folder}>
                Add to draft
              </button>
            </form>
            {r.folders.length === 0 && <NotAvailable what="Room folders for the empty template" why="Folders come from the room template; custom room folders are not offered by the API." />}
          </Section>
          <Section title="Published documents">
            {published.data === null && !published.loading && <Empty>Nothing published yet.</Empty>}
            {published.data && published.data.items.length === 0 && <Empty>The published version has no documents.</Empty>}
            {published.data && published.data.items.length > 0 && (
              <ul className="list">
                {published.data.items.map((d) => (
                  <li key={d.asset_id}>
                    {d.name} <span className="muted">in {folderName(r, d.folder_id)}</span>
                  </li>
                ))}
              </ul>
            )}
          </Section>
          <Invitations roomId={id} />
          <Guests roomId={id} />
          <QandA roomId={id} admin />
        </>
      )}
    </>
  );
}

function Invitations({ roomId }: { roomId: string }) {
  const list = useLoad(() => api.invitations(roomId), [roomId]);
  const act = useAction();
  const [email, setEmail] = useState("");
  const [hours, setHours] = useState(72);
  const [created, setCreated] = useState<Invitation | null>(null);
  const [copied, setCopied] = useState(false);
  const invite = async (e: FormEvent) => {
    e.preventDefault();
    const inv = await act.run(() => api.invite(roomId, email.trim(), hours));
    if (inv) {
      setCreated(inv);
      setEmail("");
      list.reload();
    }
  };
  const link = created ? `${window.location.origin}/#/invite/${created.token}` : "";
  return (
    <Section title="Invitations">
      <p className="muted">
        An invitation works only for the invited email address, once, before it expires, and only after the investor signs in with their authenticator app.
      </p>
      <form onSubmit={invite} className="inline">
        <Field label="Investor email">{(id) => <input id={id} type="email" value={email} onChange={(e) => setEmail(e.target.value)} required maxLength={320} />}</Field>
        <Field label="Link valid for (hours)">
          {(id) => <input id={id} type="number" min={1} max={720} value={hours} onChange={(e) => setHours(Number(e.target.value))} required />}
        </Field>
        <button type="submit" disabled={act.busy || !email.trim()}>
          Create invitation
        </button>
      </form>
      <ErrorBox error={act.error} />
      {act.notice && <Notice text={act.notice} />}
      {created && (
        <div className="once" role="status">
          <p>
            <strong>Invitation link for {created.email}</strong> — shown only once; send it to the investor yourself. It expires {fmtDate(created.expires_at)}.
          </p>
          <label htmlFor="invite-link">Invitation link</label>
          <input id="invite-link" readOnly value={link} onFocus={(e) => e.target.select()} />
          <button
            type="button"
            onClick={() => {
              const el = document.getElementById("invite-link") as HTMLInputElement | null;
              el?.select();
              navigator.clipboard?.writeText(link).catch(() => undefined);
              setCopied(true);
            }}
          >
            Copy link
          </button>
          {copied && <span role="status">Link copied (or selected — press Ctrl/Cmd+C).</span>}
          <button type="button" onClick={() => (setCreated(null), setCopied(false))}>
            Done
          </button>
        </div>
      )}
      {list.loading && <Loading what="Loading invitations" />}
      <ErrorBox error={list.error} onRetry={list.reload} />
      {list.data && list.data.items.length === 0 && <Empty>No invitations yet.</Empty>}
      {list.data && list.data.items.length > 0 && (
        <table>
          <caption className="sr-only">Invitations</caption>
          <thead>
            <tr>
              <th scope="col">Email</th>
              <th scope="col">Status</th>
              <th scope="col">Expires</th>
              <th scope="col">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((i) => (
              <tr key={i.id}>
                <td>{i.email}</td>
                <td>{i.status}</td>
                <td>{fmtDate(i.expires_at)}</td>
                <td>
                  {i.status === "pending" && (
                    <ConfirmButton
                      label="Revoke invitation"
                      confirm="The link will stop working."
                      disabled={act.busy}
                      onConfirm={async () => (await act.run(() => api.revokeInvitation(i.id), "Invitation revoked.")) && list.reload()}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

function Guests({ roomId }: { roomId: string }) {
  const list = useLoad(() => api.guests(roomId), [roomId]);
  const act = useAction();
  const [until, setUntil] = useState<Record<string, string>>({});
  return (
    <Section title="Guests with access">
      {list.loading && <Loading what="Loading guests" />}
      <ErrorBox error={list.error} onRetry={list.reload} />
      {list.data && list.data.items.length === 0 && <Empty>No one has accepted an invitation to this room yet, or all access was revoked.</Empty>}
      {list.data && list.data.items.length > 0 && (
        <table>
          <caption className="sr-only">Guests</caption>
          <thead>
            <tr>
              <th scope="col">Guest</th>
              <th scope="col">Access ends</th>
              <th scope="col">Set access end</th>
              <th scope="col">
                <span className="sr-only">Revoke</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((g) => (
              <tr key={g.grant_id}>
                <td>{g.display_name || `Guest ${g.membership_id.slice(0, 8)}`}</td>
                <td>{g.expired ? `Expired ${fmtDate(g.expires_at)}` : g.expires_at ? fmtDate(g.expires_at) : "No end date"}</td>
                <td>
                  {!g.expired && (
                    <form
                      className="inline"
                      onSubmit={async (e) => {
                        e.preventDefault();
                        const v = until[g.membership_id];
                        if (v && (await act.run(() => api.expireGuest(roomId, g.membership_id, new Date(v).toISOString()), "Access end date set."))) list.reload();
                      }}
                    >
                      <label className="sr-only" htmlFor={`exp-${g.grant_id}`}>
                        Access ends at, for {g.display_name}
                      </label>
                      <input id={`exp-${g.grant_id}`} type="datetime-local" step={1} value={until[g.membership_id] ?? ""} onChange={(e) => setUntil({ ...until, [g.membership_id]: e.target.value })} required />
                      <button type="submit" disabled={act.busy || !until[g.membership_id]}>
                        Set end
                      </button>
                    </form>
                  )}
                </td>
                <td>
                  <ConfirmButton
                    label="Revoke access"
                    confirm={`Revoke ${g.display_name || "this guest"}'s access now?`}
                    disabled={act.busy}
                    onConfirm={async () => (await act.run(() => api.revokeGuest(roomId, g.membership_id), "Access revoked.")) && list.reload()}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="muted">An end date can be set or brought forward; moving it later is a privileged operation.</p>
      <ErrorBox error={act.error} />
      {act.notice && <Notice text={act.notice} />}
    </Section>
  );
}

function GuestRoom({ id }: { id: string }) {
  const room = useLoad(() => api.room(id), [id]);
  const docs = useLoad(() => api.roomDocuments(id, "published"), [id]);
  const r = room.data;
  return (
    <>
      <p>
        <a href="#/rooms">← Your rooms</a>
      </p>
      {room.loading && <Loading what="Loading room" />}
      {room.error && (
        <div className="error" role="alert">
          <p>{room.error.code === "NOT_FOUND" ? "This room is not available to you. Your access may have been revoked or may have expired." : room.error.message}</p>
        </div>
      )}
      {r && (
        <>
          <h1>{r.name}</h1>
          {r.published_version && <p className="muted">Version {r.published_version.seq}, published {fmtDate(r.published_version.published_at)}</p>}
          <Section title="Documents">
            {docs.loading && <Loading what="Loading documents" />}
            <ErrorBox error={docs.error} onRetry={docs.reload} />
            {docs.data && docs.data.items.length === 0 && <Empty>This room has no documents yet.</Empty>}
            {docs.data &&
              r.folders
                .filter((f) => docs.data!.items.some((d) => d.folder_id === f.id))
                .map((f) => (
                  <div key={f.id}>
                    <h3>{f.name}</h3>
                    <ul className="list">
                      {docs.data!.items
                        .filter((d) => d.folder_id === f.id)
                        .map((d) => (
                          <li key={d.asset_id}>
                            <span className="docname">{d.name}</span> <span className="muted">{d.content_type}</span> <span className="badge">{d.classification}</span>{" "}
                            <GuestDownload assetId={d.asset_id} />
                          </li>
                        ))}
                    </ul>
                  </div>
                ))}
            <p className="muted">Protected files open only in the BLACKBOX Desktop app on an approved device. A download works only for documents the company has shared with you individually.</p>
          </Section>
          <QandA roomId={id} admin={false} />
        </>
      )}
    </>
  );
}

function QandA({ roomId, admin }: { roomId: string; admin: boolean }) {
  const list = useLoad(() => api.questions(roomId), [roomId]);
  const act = useAction();
  const [body, setBody] = useState("");
  const [answers, setAnswers] = useState<Record<string, string>>({});
  return (
    <Section title="Questions and answers">
      <p className="muted">{admin ? "Questions from guests. Answers become visible to the asking guest once approved." : "Your questions are private to you and the company."}</p>
      {list.loading && <Loading what="Loading questions" />}
      <ErrorBox error={list.error} onRetry={list.reload} />
      {list.data && list.data.items.length === 0 && <Empty>No questions yet.</Empty>}
      {list.data && list.data.items.length > 0 && (
        <ul className="list">
          {list.data.items.map((q) => (
            <li key={q.id}>
              <p>
                <strong>Q:</strong> {q.body}
              </p>
              {q.answers.map((a) => (
                <p key={a.id}>
                  <strong>A:</strong> {a.body} {admin && !a.approved && (
                    <button type="button" disabled={act.busy} onClick={async () => (await act.run(() => api.approve(a.id), "Answer approved.")) && list.reload()}>
                      Approve answer
                    </button>
                  )}
                  {admin && a.approved && <span className="badge">approved</span>}
                </p>
              ))}
              {admin && (
                <form
                  className="inline"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (await act.run(() => api.answer(q.id, answers[q.id] ?? ""), "Answer saved (not yet approved).")) {
                      setAnswers({ ...answers, [q.id]: "" });
                      list.reload();
                    }
                  }}
                >
                  <Field label="Answer">{(fid) => <input id={fid} value={answers[q.id] ?? ""} onChange={(e) => setAnswers({ ...answers, [q.id]: e.target.value })} required maxLength={8000} />}</Field>
                  <button type="submit" disabled={act.busy || !(answers[q.id] ?? "").trim()}>
                    Save answer
                  </button>
                </form>
              )}
            </li>
          ))}
        </ul>
      )}
      {!admin && (
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (await act.run(() => api.ask(roomId, body.trim(), null), "Question sent.")) {
              setBody("");
              list.reload();
            }
          }}
        >
          <Field label="Ask a question">{(fid) => <textarea id={fid} value={body} onChange={(e) => setBody(e.target.value)} required maxLength={4000} rows={3} />}</Field>
          <button type="submit" disabled={act.busy || !body.trim()}>
            Send question
          </button>
        </form>
      )}
      <ErrorBox error={act.error} />
      {act.notice && <Notice text={act.notice} />}
    </Section>
  );
}

function GuestDownload({ assetId }: { assetId: string }) {
  const act = useAction();
  return (
    <>
      <button
        type="button"
        disabled={act.busy}
        onClick={async () => {
          const b = await act.run(() => api.protectedFile(assetId));
          if (b) downloadBlob(`${assetId}.blackbox`, b);
        }}
      >
        Download protected file
      </button>
      {act.error && (
        <span role="alert" className="error small">
          {act.error.code === "NOT_FOUND" ? "This document's file has not been shared with you, or it is not uploaded yet." : act.error.message}
        </span>
      )}
    </>
  );
}
