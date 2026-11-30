import { useState, type FormEvent } from "react";
import { api, type Asset, type Membership } from "./api";
import { ConfirmButton, Empty, ErrorBox, Field, fmtDate, Loading, NotAvailable, Notice, Section, useAction, useLoad } from "./ui";

const isAdmin = (m: Membership) => m.role === "owner" || m.role === "admin";

export function Documents({ me, assetId }: { me: Membership; assetId?: string }) {
  if (assetId) return <AssetDetail me={me} id={assetId} />;
  return <Catalog me={me} />;
}

function Catalog({ me }: { me: Membership }) {
  const admin = isAdmin(me);
  const [ds, setDs] = useState("");
  const [folder, setFolder] = useState("");
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const datasets = useLoad(() => api.datasets(), []);
  const folders = useLoad(() => (ds ? api.folders(ds) : Promise.resolve({ items: [] })), [ds]);
  const assets = useLoad(() => api.assets({ dataset_id: ds || undefined, folder_id: folder || undefined, q: query || undefined }), [ds, folder, query]);
  const act = useAction();
  const [newDs, setNewDs] = useState("");
  const [newFolder, setNewFolder] = useState("");
  const workspaces = useLoad(() => (admin ? api.workspaces() : Promise.resolve({ items: [] })), [admin]);

  const createDataset = async (e: FormEvent) => {
    e.preventDefault();
    const ws = workspaces.data?.items[0]?.id;
    if (!ws) return;
    const d = await act.run(() => api.createDataset(ws, newDs.trim(), ""), `Dataset “${newDs.trim()}” created.`);
    if (d) {
      setNewDs("");
      setDs(d.id);
      datasets.reload();
    }
  };
  const createFolder = async (e: FormEvent) => {
    e.preventDefault();
    const f = await act.run(() => api.createFolder(ds, newFolder.trim()), `Folder “${newFolder.trim()}” created.`);
    if (f) {
      setNewFolder("");
      folders.reload();
    }
  };

  return (
    <>
      <h1>Documents</h1>
      <ErrorBox error={act.error} />
      {act.notice && <Notice text={act.notice} />}
      <div className="cols">
        <Section title="Datasets and folders">
          {datasets.loading && <Loading what="Loading datasets" />}
          <ErrorBox error={datasets.error} onRetry={datasets.reload} />
          {datasets.data && datasets.data.items.length === 0 && <Empty>No datasets yet{admin ? ". Create the first one below." : " that you can see."}</Empty>}
          {datasets.data && datasets.data.items.length > 0 && (
            <Field label="Dataset">
              {(id) => (
                <select id={id} value={ds} onChange={(e) => (setDs(e.target.value), setFolder(""))}>
                  <option value="">All datasets</option>
                  {datasets.data!.items.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name} ({d.asset_count})
                    </option>
                  ))}
                </select>
              )}
            </Field>
          )}
          {ds && folders.data && (
            <Field label="Folder">
              {(id) => (
                <select id={id} value={folder} onChange={(e) => setFolder(e.target.value)}>
                  <option value="">All folders</option>
                  {folders.data!.items.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.name} ({f.asset_count})
                    </option>
                  ))}
                </select>
              )}
            </Field>
          )}
          {admin && (
            <form onSubmit={createDataset} className="inline">
              <Field label="New dataset name">{(id) => <input id={id} value={newDs} onChange={(e) => setNewDs(e.target.value)} required maxLength={200} />}</Field>
              <button type="submit" disabled={act.busy || !newDs.trim() || !workspaces.data?.items.length}>
                Create dataset
              </button>
              <ErrorBox error={workspaces.error} onRetry={workspaces.reload} />
            </form>
          )}
          {admin && ds && (
            <form onSubmit={createFolder} className="inline">
              <Field label="New folder name">{(id) => <input id={id} value={newFolder} onChange={(e) => setNewFolder(e.target.value)} required maxLength={200} />}</Field>
              <button type="submit" disabled={act.busy || !newFolder.trim()}>
                Create folder
              </button>
            </form>
          )}
        </Section>
        {(admin || me.role === "member") && datasets.data && datasets.data.items.length > 0 && (
          <RegisterDocument datasets={datasets.data.items} ds={ds} folder={folder} onDone={() => (assets.reload(), datasets.reload(), folders.reload())} />
        )}
      </div>
      <Section title="Documents in view">
        <form
          role="search"
          className="inline"
          onSubmit={(e) => {
            e.preventDefault();
            setQuery(search.trim());
          }}
        >
          <Field label="Search by name">{(id) => <input id={id} type="search" value={search} maxLength={100} onChange={(e) => setSearch(e.target.value)} />}</Field>
          <button type="submit" disabled={search.trim() === query}>
            Search
          </button>
          {query && (
            <button type="button" onClick={() => (setSearch(""), setQuery(""))}>
              Clear search
            </button>
          )}
        </form>
        {assets.loading && <Loading what="Loading documents" />}
        <ErrorBox error={assets.error} onRetry={assets.reload} />
        {assets.data && assets.data.items.length === 0 && <Empty>{query ? `No document name contains “${query}”.` : "No documents here yet."}</Empty>}
        {assets.data && assets.data.items.length > 0 && (
          <>
            <p className="muted">
              {assets.data.total} document{assets.data.total === 1 ? "" : "s"} you may see
            </p>
            <AssetTable items={assets.data.items} />
          </>
        )}
      </Section>
    </>
  );
}

function AssetTable({ items }: { items: Asset[] }) {
  return (
    <table>
      <caption className="sr-only">Documents</caption>
      <thead>
        <tr>
          <th scope="col">Name</th>
          <th scope="col">Classification</th>
          <th scope="col">State</th>
          <th scope="col">Retention until</th>
          <th scope="col">Tags</th>
        </tr>
      </thead>
      <tbody>
        {items.map((a) => (
          <tr key={a.id}>
            <td>
              <a href={`#/documents/${a.id}`}>{a.name}</a>
            </td>
            <td>{a.classification}</td>
            <td>
              {a.lifecycle}
              {a.legal_hold && <span className="badge">legal hold</span>}
            </td>
            <td>{a.retention_until ?? "—"}</td>
            <td>{a.tags.join(", ") || "—"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function RegisterDocument({ datasets, ds, folder, onDone }: { datasets: { id: string; name: string }[]; ds: string; folder: string; onDone: () => void }) {
  const [name, setName] = useState("");
  const [ctype, setCtype] = useState("application/pdf");
  const [cls, setCls] = useState("confidential");
  const [tags, setTags] = useState("");
  const [retention, setRetention] = useState("");
  const [target, setTarget] = useState(ds || datasets[0].id);
  const act = useAction();
  const dataset = ds || target;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const a = await act.run(
      () =>
        api.createAsset({
          dataset_id: dataset,
          folder_id: ds && folder ? folder : null,
          name: name.trim(),
          content_type: ctype.trim().toLowerCase(),
          classification: cls,
          tags: tags
            .split(",")
            .map((t) => t.trim().toLowerCase())
            .filter(Boolean),
          provenance: { source: "manual", note: "registered in the web app; contents not uploaded" },
          retention_until: retention || null,
        }),
      `Document “${name.trim()}” registered.`,
    );
    if (a) {
      setName("");
      setTags("");
      setRetention("");
      onDone();
    }
  };
  return (
    <Section title="Register a document">
      <NotAvailable
        what="Encrypted file upload"
        why="The upload path (POOL-02: object storage, ingest scanning, TDF encryption) is not built. Choosing a file below only fills in its name and type in your browser; the file contents never leave your device."
      />
      <form onSubmit={submit}>
        {!ds && (
          <Field label="Dataset">
            {(id) => (
              <select id={id} value={target} onChange={(e) => setTarget(e.target.value)}>
                {datasets.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name}
                  </option>
                ))}
              </select>
            )}
          </Field>
        )}
        <Field label="Take name and type from a local file (optional)">
          {(id) => (
            <input
              id={id}
              type="file"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) {
                  setName(f.name);
                  if (f.type) setCtype(f.type);
                }
              }}
            />
          )}
        </Field>
        <Field label="Document name">{(id) => <input id={id} value={name} onChange={(e) => setName(e.target.value)} required maxLength={255} />}</Field>
        <Field label="Content type">{(id) => <input id={id} value={ctype} onChange={(e) => setCtype(e.target.value)} required maxLength={127} />}</Field>
        <Field label="Classification">
          {(id) => (
            <select id={id} value={cls} onChange={(e) => setCls(e.target.value)}>
              {["public", "internal", "confidential", "restricted"].map((c) => (
                <option key={c}>{c}</option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Tags (comma separated)" hint="Lowercase letters, digits, - and _.">
          {(id) => <input id={id} value={tags} onChange={(e) => setTags(e.target.value)} aria-describedby={id + "-hint"} />}
        </Field>
        <Field label="Retain until (optional)" hint="Records retention: the document cannot be deleted before the end of this day (UTC).">
          {(id) => <input id={id} type="date" value={retention} onChange={(e) => setRetention(e.target.value)} aria-describedby={id + "-hint"} />}
        </Field>
        {folder && <p className="muted">It will be filed in the selected folder.</p>}
        <ErrorBox error={act.error} />
        {act.notice && <Notice text={act.notice} />}
        <button type="submit" disabled={act.busy || !name.trim()}>
          Register document
        </button>
      </form>
    </Section>
  );
}

function AssetDetail({ me, id }: { me: Membership; id: string }) {
  const admin = isAdmin(me);
  const asset = useLoad(() => api.asset(id), [id]);
  const act = useAction();
  const [until, setUntil] = useState("");
  const [purged, setPurged] = useState(false);
  const a = asset.data;
  const op = async (fn: () => Promise<unknown>, ok: string) => {
    const r = await act.run(fn, ok);
    if (r) asset.reload();
  };
  if (purged)
    return (
      <>
        <h1>Document purged</h1>
        <Notice text="The document was purged. Its record is kept only in the audit trail." />
        <a href="#/documents">Back to documents</a>
      </>
    );
  return (
    <>
      <p>
        <a href="#/documents">← All documents</a>
      </p>
      {asset.loading && <Loading what="Loading document" />}
      <ErrorBox error={asset.error} onRetry={asset.reload} />
      {a && (
        <>
          <h1>{a.name}</h1>
          <ErrorBox error={act.error} />
          {act.notice && <Notice text={act.notice} />}
          <Section title="Metadata">
            <dl className="meta">
              <dt>Content type</dt>
              <dd>{a.content_type}</dd>
              <dt>Classification</dt>
              <dd>{a.classification}</dd>
              <dt>State</dt>
              <dd>{a.lifecycle}</dd>
              <dt>Tags</dt>
              <dd>{a.tags.join(", ") || "—"}</dd>
              <dt>Provenance</dt>
              <dd>
                {a.provenance.source}
                {a.provenance.note ? ` — ${a.provenance.note}` : ""}
              </dd>
              <dt>Retain until</dt>
              <dd>{a.retention_until ?? "No retention floor"}</dd>
              <dt>Legal hold</dt>
              <dd>{a.legal_hold ? "Yes" : "No"}</dd>
              {a.purge_after && (
                <>
                  <dt>Can be purged after</dt>
                  <dd>{fmtDate(a.purge_after)}</dd>
                </>
              )}
              <dt>Registered</dt>
              <dd>{fmtDate(a.created_at)}</dd>
            </dl>
            <NotAvailable what="Editing metadata" why="Document metadata is write-once in this release." />
            <NotAvailable what="Opening the document in the browser" why="Protected files open only in the BLACKBOX Desktop app (keys are released to approved devices); here you can download the encrypted file." />
          </Section>
          <ProtectedFile assetId={id} />
          {admin && (
            <Section title="Deletion, retention and legal hold">
              <p className="muted">
                Delete moves the document to the bin (tombstone); members and rooms stop seeing it at once. Purge destroys it after the tenant's bin
                period. A retention floor blocks both; a legal hold blocks purge. Every change is recorded in the revocation ledger.
              </p>
              <div className="actions">
                {a.lifecycle === "active" && (
                  <ConfirmButton label="Delete" confirm="Move this document to the bin?" disabled={act.busy} onConfirm={() => op(() => api.tombstone(id), "Document moved to the bin.")} />
                )}
                {a.lifecycle === "tombstoned" && (
                  <button type="button" disabled={act.busy} onClick={() => op(() => api.restore(id), "Document restored.")}>
                    Restore
                  </button>
                )}
                {a.lifecycle === "tombstoned" && (
                  <ConfirmButton
                    label="Purge"
                    confirm="Destroy this document permanently? This cannot be undone."
                    disabled={act.busy}
                    onConfirm={async () => {
                      const r = await act.run(() => api.purge(id));
                      if (r) setPurged(true);
                    }}
                  />
                )}
                {!a.legal_hold && (
                  <ConfirmButton
                    label="Place legal hold"
                    confirm="Releasing a hold is not possible here. Place it?"
                    disabled={act.busy}
                    onConfirm={() => op(() => api.hold(id), "Legal hold placed.")}
                  />
                )}
              </div>
              {a.legal_hold && <NotAvailable what="Releasing a legal hold" why="Release is a privileged operation outside this application." />}
              <form
                className="inline"
                onSubmit={(e) => {
                  e.preventDefault();
                  void op(() => api.retention(id, until), "Retention extended.");
                }}
              >
                <Field label="Extend retention until" hint="Retention can only be extended here; shortening it is privileged.">
                  {(fid) => <input id={fid} type="date" value={until} onChange={(e) => setUntil(e.target.value)} required aria-describedby={fid + "-hint"} />}
                </Field>
                <button type="submit" disabled={act.busy || !until}>
                  Extend retention
                </button>
              </form>
            </Section>
          )}
          {admin && <Grants assetId={id} />}
        </>
      )}
    </>
  );
}

function Grants({ assetId }: { assetId: string }) {
  const grants = useLoad(() => api.grants(assetId), [assetId]);
  const members = useLoad(() => api.members(), []);
  const act = useAction();
  const [who, setWho] = useState("");
  const [view, setView] = useState(true);
  const [expires, setExpires] = useState("");
  const names = new Map((members.data?.items ?? []).map((m) => [m.membership_id, m.display_name || m.membership_id.slice(0, 8)]));
  const grantees = (members.data?.items ?? []).filter((m) => m.status === "active" && (m.role === "member" || m.role === "guest"));
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await act.run(
      () => api.grant(assetId, who, view ? ["metadata", "view"] : ["metadata"], expires ? new Date(expires).toISOString() : null),
      "Access granted.",
    );
    if (r) {
      setExpires("");
      grants.reload();
    }
  };
  const now = Date.now();
  return (
    <Section title="Who else can see this document">
      <p className="muted">Admins see every document. Members see documents they registered and documents granted to them here.</p>
      {grants.loading && <Loading what="Loading access" />}
      <ErrorBox error={grants.error} onRetry={grants.reload} />
      {grants.data && grants.data.items.length === 0 && <Empty>No one has been granted access to this document.</Empty>}
      {grants.data && grants.data.items.length > 0 && (
        <table>
          <caption className="sr-only">Grants</caption>
          <thead>
            <tr>
              <th scope="col">Member</th>
              <th scope="col">Access</th>
              <th scope="col">Expires</th>
              <th scope="col">Status</th>
              <th scope="col">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {grants.data.items.map((g) => {
              const status = g.revoked_at ? "revoked" : g.expires_at && Date.parse(g.expires_at) <= now ? "expired" : "active";
              return (
                <tr key={g.id}>
                  <td>{names.get(g.membership_id) ?? g.membership_id.slice(0, 8)}</td>
                  <td>{g.actions.join(", ")}</td>
                  <td>{g.expires_at ? fmtDate(g.expires_at) : "Never"}</td>
                  <td>{status}</td>
                  <td>
                    {status === "active" && (
                      <ConfirmButton
                        label="Revoke"
                        confirm="Revoke this access now?"
                        disabled={act.busy}
                        onConfirm={async () => (await act.run(() => api.revokeGrant(g.id), "Access revoked.")) && grants.reload()}
                      />
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      <form onSubmit={submit} className="inline">
        <Field label="Grant access to">
          {(id) => (
            <select id={id} value={who} onChange={(e) => setWho(e.target.value)} required>
              <option value="">Choose a member…</option>
              {grantees.map((m) => (
                <option key={m.membership_id} value={m.membership_id}>
                  {(m.display_name || m.membership_id.slice(0, 8)) + (m.role === "guest" ? " (investor)" : "")}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Allow viewing (not only metadata)">{(id) => <input id={id} type="checkbox" checked={view} onChange={(e) => setView(e.target.checked)} />}</Field>
        <Field label="Access expires (optional)">{(id) => <input id={id} type="datetime-local" step={1} value={expires} onChange={(e) => setExpires(e.target.value)} />}</Field>
        <button type="submit" disabled={act.busy || !who}>
          Grant access
        </button>
      </form>
      {grantees.length === 0 && members.data && <Empty>There are no members to grant access to. Add one on the Team page.</Empty>}
      <ErrorBox error={act.error} />
      {act.notice && <Notice text={act.notice} />}
    </Section>
  );
}

export function downloadBlob(name: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function ProtectedFile({ assetId }: { assetId: string }) {
  const versions = useLoad(() => api.versions(assetId), [assetId]);
  const act = useAction();
  const latest = versions.data?.items.find((v) => v.state === "available");
  return (
    <Section title="Protected file">
      <p className="muted">
        Files are encrypted on the uploader's computer by the BLACKBOX Desktop app before they leave it; the server stores and checks only the encrypted container
        (it cannot see the contents). Upload from the Desktop app with this document selected.
      </p>
      {versions.loading && <Loading what="Loading versions" />}
      <ErrorBox error={versions.error} onRetry={versions.reload} />
      {versions.data && versions.data.items.length === 0 && <Empty>Awaiting protected upload from the BLACKBOX Desktop app.</Empty>}
      {versions.data && versions.data.items.length > 0 && (
        <table>
          <caption className="sr-only">Versions</caption>
          <thead>
            <tr>
              <th scope="col">Version</th>
              <th scope="col">State</th>
              <th scope="col">Size</th>
              <th scope="col">Uploaded</th>
            </tr>
          </thead>
          <tbody>
            {versions.data.items.map((v) => (
              <tr key={v.seq}>
                <td>{v.seq}</td>
                <td>{v.state === "available" ? "available" : v.state === "rejected" ? "rejected" : "awaiting upload"}</td>
                <td>{(v.size_bytes / 1024).toFixed(1)} KiB</td>
                <td>{fmtDate(v.uploaded_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <button
        type="button"
        disabled={act.busy || !latest}
        title={latest ? undefined : "No uploaded version yet"}
        onClick={async () => {
          const b = await act.run(() => api.protectedFile(assetId), "Protected file downloaded. Open it with the BLACKBOX Desktop app.");
          if (b) downloadBlob(`${assetId}.blackbox`, b);
        }}
      >
        Download protected file
      </button>
      <ErrorBox error={act.error} />
      {act.notice && <Notice text={act.notice} />}
    </Section>
  );
}
