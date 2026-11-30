import { useCallback, useEffect, useState } from "react";
import { api, ApiError, setTenant, type Me, type Membership } from "./api";
import { accessToken, claims, handleCallback, loadConfig, login, logout, wasSignedIn } from "./auth";
import { Activity } from "./Activity";
import { Documents } from "./Documents";
import { Invite } from "./Invite";
import { Rooms } from "./Rooms";
import { Security } from "./Security";
import { Team } from "./Team";
import { ErrorBox, Loading, NotAvailable, Section } from "./ui";

const TENANT = "bb.tenant"; // selected tenant id: a preference, not a credential

function useHash() {
  const [hash, setHash] = useState(window.location.hash || "#/");
  useEffect(() => {
    const on = () => setHash(window.location.hash || "#/");
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return hash;
}

type Nav = { key: string; label: string };
export function navFor(role: Membership["role"]): Nav[] {
  switch (role) {
    case "owner":
    case "admin":
      return [
        { key: "documents", label: "Documents" },
        { key: "rooms", label: "Data rooms" },
        { key: "team", label: "Team" },
        { key: "activity", label: "Activity" },
        { key: "security", label: "Security" },
      ];
    case "member":
      return [{ key: "documents", label: "Documents" }];
    case "auditor":
      return [
        { key: "activity", label: "Activity" },
        { key: "security", label: "Security" },
      ];
    case "guest":
      return [{ key: "rooms", label: "Data rooms" }];
  }
}

type Phase = { k: "boot" } | { k: "signed-out"; error?: string } | { k: "ready" };

export function App() {
  const [phase, setPhase] = useState<Phase>({ k: "boot" });
  const [bootError, setBootError] = useState("");
  useEffect(() => {
    (async () => {
      try {
        await loadConfig();
      } catch {
        setBootError("The application configuration could not be loaded.");
        return;
      }
      const cb = await handleCallback();
      if (cb.handled && cb.ok) return setPhase({ k: "ready" });
      if (cb.handled) return setPhase({ k: "signed-out", error: cb.error });
      if (accessToken()) return setPhase({ k: "ready" });
      if (wasSignedIn()) return void login({ silent: true }); // reload: tokens were memory-only
      setPhase({ k: "signed-out" });
    })();
  }, []);
  if (bootError) return <ErrorPage text={bootError} />;
  if (phase.k === "boot") return <Loading what="Signing in" />;
  if (phase.k === "signed-out") return <SignIn error={phase.error} />;
  return <Shell />;
}

function ErrorPage({ text }: { text: string }) {
  return (
    <main id="main" className="narrow">
      <h1>BLACKBOX Data Pool</h1>
      <div className="error" role="alert">
        <p>{text}</p>
      </div>
    </main>
  );
}

function SignIn({ error }: { error?: string }) {
  const invite = window.location.hash.startsWith("#/invite/");
  return (
    <main id="main" className="narrow">
      <h1>BLACKBOX Data Pool</h1>
      <p>{invite ? "You have been invited to an investor data room. Sign in to accept the invitation." : "Startup data pool and investor data rooms."}</p>
      {error && (
        <div className="error" role="alert">
          <p>{error}</p>
        </div>
      )}
      <button type="button" className="primary" onClick={() => void login()}>
        Sign in
      </button>
    </main>
  );
}

function Shell() {
  const hash = useHash();
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [tenant, setT] = useState<string | null>(() => sessionStorage.getItem(TENANT));
  const loadMe = useCallback(() => {
    setError(null);
    api.me().then(setMe, (e) => setError(e instanceof ApiError ? e : new ApiError("INTERNAL", 0)));
  }, []);
  useEffect(loadMe, [loadMe]);
  const choose = (t: string | null) => {
    setTenant(t);
    setT(t);
    if (t) sessionStorage.setItem(TENANT, t);
    else sessionStorage.removeItem(TENANT);
  };
  const ms = me?.memberships ?? [];
  const current = ms.find((m) => m.tenant_id === tenant) ?? (ms.length === 1 ? ms[0] : undefined);
  setTenant(current ? current.tenant_id : null);
  const [, page, sub] = hash.split("/");
  const user = claims();

  let body: React.ReactNode;
  if (error) body = <ErrorBox error={error} onRetry={loadMe} />;
  else if (!me) body = <Loading what="Loading your account" />;
  else if (page === "invite" && sub)
    body = (
      <Invite
        token={sub}
        onRedeemed={(t, room) => {
          choose(t);
          loadMe();
          // replace (not push) the invite URL so the token does not stay in history
          window.history.replaceState(null, "", `/#/rooms/${room}`);
          window.dispatchEvent(new HashChangeEvent("hashchange"));
        }}
      />
    );
  else if (page === "account") body = <Account me={me} />;
  else if (ms.length === 0) body = <NoCompany me={me} />;
  else if (!current) body = <ChooseTenant ms={ms} onChoose={choose} />;
  else {
    const nav = navFor(current.role);
    const key = nav.some((n) => n.key === page) ? page : undefined;
    if (!key && page && page !== "") body = <Forbidden />;
    else if (!key) {
      window.location.replace(`#/${nav[0].key}`);
      body = <Loading />;
    } else if (key === "documents") body = <Documents me={current} assetId={sub} key={current.tenant_id} />;
    else if (key === "rooms") body = <Rooms me={current} roomId={sub} key={current.tenant_id + (sub ?? "")} />;
    else if (key === "team") body = <Team me={current} key={current.tenant_id} />;
    else if (key === "security") body = <Security me={current} key={current.tenant_id} />;
    else body = <Activity key={current.tenant_id} />;
  }

  return (
    <>
      <a className="skip" href="#main" onClick={(e) => (e.preventDefault(), document.getElementById("main")?.focus())}>
        Skip to content
      </a>
      <header className="top">
        <span className="brand">BLACKBOX Data Pool</span>
        {current && (
          <nav aria-label="Main">
            <ul>
              {navFor(current.role).map((n) => (
                <li key={n.key}>
                  <a href={`#/${n.key}`} aria-current={page === n.key ? "page" : undefined}>
                    {n.label}
                  </a>
                </li>
              ))}
            </ul>
          </nav>
        )}
        <div className="who">
          {ms.length > 1 && (
            <>
              <label htmlFor="tenant-select" className="sr-only">
                Company
              </label>
              <select id="tenant-select" value={current?.tenant_id ?? ""} onChange={(e) => choose(e.target.value || null)}>
                <option value="">Choose company…</option>
                {ms.map((m) => (
                  <option key={m.tenant_id} value={m.tenant_id}>
                    {m.tenant_slug} ({m.role})
                  </option>
                ))}
              </select>
            </>
          )}
          {ms.length === 1 && current && (
            <span>
              {current.tenant_slug} · {current.role}
            </span>
          )}
          <a href="#/account">{user.email ?? user.preferred_username ?? "My account"}</a>
          <button type="button" onClick={logout}>
            Sign out
          </button>
        </div>
      </header>
      <main id="main" tabIndex={-1}>
        {body}
      </main>
    </>
  );
}

function Forbidden() {
  return (
    <div className="error" role="alert">
      <h1>Not available</h1>
      <p>This page is not available for your role in this company.</p>
    </div>
  );
}

function ChooseTenant({ ms, onChoose }: { ms: Membership[]; onChoose: (t: string) => void }) {
  return (
    <>
      <h1>Choose a company</h1>
      <p>You belong to several companies. Each one is shown separately.</p>
      <ul className="list">
        {ms.map((m) => (
          <li key={m.tenant_id}>
            <button type="button" onClick={() => onChoose(m.tenant_id)}>
              {m.tenant_slug} ({m.role})
            </button>
          </li>
        ))}
      </ul>
    </>
  );
}

function AccountCode({ me }: { me: Me }) {
  if (!me.account_code) return <NotAvailable what="Account code" why="The server does not offer account codes." />;
  return (
    <div className="field">
      <label htmlFor="account-code">Your account code</label>
      <input id="account-code" readOnly value={me.account_code} onFocus={(e) => e.target.select()} />
      <p className="hint">Give it to a company admin so they can add you to their team. It identifies only you.</p>
    </div>
  );
}

function Account({ me }: { me: Me }) {
  const c = claims();
  return (
    <>
      <h1>My account</h1>
      <Section title="Identity">
        <p>Signed in as {c.email ?? c.preferred_username ?? "unknown"}.</p>
        <AccountCode me={me} />
      </Section>
      <Section title="Companies">
        {me.memberships.length === 0 ? (
          <p>You are not a member of any company yet.</p>
        ) : (
          <ul className="list">
            {me.memberships.map((m) => (
              <li key={m.tenant_id}>
                {m.tenant_slug} — {m.role}
              </li>
            ))}
          </ul>
        )}
      </Section>
    </>
  );
}

function NoCompany({ me }: { me: Me }) {
  return (
    <>
      <h1>Welcome</h1>
      <Section title="You are not part of a company yet">
        <p>If a company invited you to a data room, open the invitation link you received. To join a company's team, send its admin your account code.</p>
        <AccountCode me={me} />
        <NotAvailable
          what="Company onboarding"
          why="Creating a company and its first admin is an operator step (identity provisioning, IAM) and cannot be done from this application. In development it is infra/dev/datapool/provision.sh."
        />
      </Section>
    </>
  );
}
