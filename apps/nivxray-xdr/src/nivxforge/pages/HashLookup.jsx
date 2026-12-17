import React from "react";
import { Link } from "react-router-dom";
import { ArrowUpRight, Hash, Search } from "lucide-react";
import api from "@/lib/api";
import { activeTenant, TENANT_BOUND_EVENT, TENANT_HEADER } from "@/lib/tenant";
import { useAuth } from "@/lib/auth";
import "./HashLookup.css";

const validHash = value => /^[a-f0-9]{64}$/.test(value);
const WINDOW_MS = 14 * 86400000;

function subscribe(fn) {
  window.addEventListener(TENANT_BOUND_EVENT, fn);
  window.addEventListener("storage", fn);
  return () => {
    window.removeEventListener(TENANT_BOUND_EVENT, fn);
    window.removeEventListener("storage", fn);
  };
}

function match(data, tenant, hash) {
  return data?.schema === "nivxforge.edr.sightings.v1" && data.tenant === tenant &&
    data.sha256 === hash && typeof data.partial === "boolean" &&
    Number.isSafeInteger(data.sightings) && data.sightings >= 0 &&
    Number.isSafeInteger(data.computers) && data.computers >= 0 &&
    data.computers <= data.sightings && Date.parse(data.end) - Date.parse(data.start) === WINDOW_MS;
}

function SearchForm({ tenant, initialHash = "", onDigest, prevalence }) {
  const [value, setValue] = React.useState(initialHash);
  const [result, setResult] = React.useState(null);
  const current = React.useRef(null);
  const hash = value.trim().toLowerCase();
  function reset() {
    current.current?.abort();
    current.current = null;
    setResult(null);
  }
  React.useEffect(() => {
    function clear(event) {
      if (event.type === "storage" && event.key && !["nvx_token","nvx_email"].includes(event.key)) return;
      reset();
      setValue("");
    }
    window.addEventListener("pagehide", clear);
    window.addEventListener("storage", clear);
    return () => {
      current.current?.abort();
      window.removeEventListener("pagehide", clear);
      window.removeEventListener("storage", clear);
    };
  }, []);
  React.useEffect(() => {
    if (!result?.data) return;
    const timer = setTimeout(() => setResult({error:"Results expired. Check the hash again."}), 90000);
    return () => clearTimeout(timer);
  }, [result]);

  async function lookup(event) {
    event.preventDefault();
    if (!validHash(hash)) return setResult({error:"Enter all 64 hexadecimal characters of the SHA-256."});
    if (activeTenant() !== tenant || current.current) return;
    if (onDigest) {
      onDigest(hash);
      if (!prevalence) return;
    }
    const controller = current.current = new AbortController();
    const stillCurrent = () => !controller.signal.aborted && activeTenant() === tenant;
    setResult({loading:true});
    try {
      const {data,status} = await api.get("/edr-hash-evidence", {
        baseURL:"/api", timeout:11000, signal:controller.signal,
        headers:{[TENANT_HEADER]:tenant, "X-NivX-SHA256":hash},
      });
      if (!stillCurrent()) return;
      if (status !== 200 || !match(data, tenant, hash)) {
        setResult({error:"Couldn’t verify the source. Counts are hidden."});
      } else setResult({data});
    } catch (err) {
      if (!stillCurrent()) return;
      const status = err.response?.status;
      setResult({error: status === 401 || status === 403 ? "Access restricted for this customer." :
        status === 429 ? "Too many checks. Try again shortly." :
        "Evidence unavailable. Use Files to search the customer index."});
    } finally {
      if (current.current === controller) current.current = null;
    }
  }
  const data = result?.data;
  const eligible = typeof tenant === "string" && tenant.toLowerCase() !== "default" &&
    process.env.REACT_APP_PRODUCT_SCOPE === "edr" && process.env.REACT_APP_EDR_EVIDENCE === true;
  const target = validHash(hash) ? "/edr/files?sha256=" + hash : "/edr/files";
  return (
    <section className="nv-hash" aria-label="File investigation">
      <div className="nv-hash__title">
        <span aria-hidden="true"><Hash size={20}/></span>
        <div><h2>{onDigest ? "File SHA-256" : "File investigation"}</h2>
          <p>{onDigest && !prevalence ? "Filter evidence for this file" : eligible ? "Endpoint sightings · Last 14 days" : "Search authorized devices by file hash"}</p>
        </div>
      </div>
      {eligible && <form onSubmit={lookup} aria-busy={!!result?.loading}>
        <input aria-label="File SHA-256" placeholder="Paste a SHA-256 hash" autoComplete="off"
               spellCheck={false} value={value} maxLength={128} aria-invalid={!!result?.error && !validHash(hash)}
               onChange={e => { reset(); setValue(e.target.value); onDigest?.(""); }}/>
        <button type="submit" disabled={!!result?.loading || !hash}>
          <Search size={15} aria-hidden="true"/>{result?.loading ? "Checking…" : onDigest && !prevalence ? "Apply hash" : "Check hash"}
        </button>
      </form>}
      {onDigest && value && <button type="button" onClick={() => { reset(); setValue(""); onDigest(""); }}>Clear</button>}
      <Link to={onDigest ? "/edr/files" : target}>Open Files <ArrowUpRight size={15} aria-hidden="true"/></Link>
      {result && (!onDigest || prevalence || result.error) && <div className="nv-hash__result" role="status">
        {result.loading ? "Reading endpoint observations…" : result.error || <>
          <strong>{data.sightings.toLocaleString()} {data.sightings === 1 ? "sighting" : "sightings"}</strong>
          <strong>{data.computers.toLocaleString()} {data.computers === 1 ? "computer" : "computers"}</strong>
          <span>{data.partial ? "Partial coverage · Scan limit reached" : "Recorded endpoint activity"} · No sandbox verdict</span>
        </>}
      </div>}
    </section>
  );
}

export default function HashLookup({ customer, blocked, initialHash, onDigest, prevalence }) {
  const { user, loading } = useAuth() || {};
  const selected = React.useSyncExternalStore(subscribe, activeTenant, () => null);
  const tenant = !blocked && !loading && user?.email && !user.disabled && !user.must_change_password &&
    selected === customer && /^[\w][\w.-]{0,79}$/.test(customer || "") ? customer : null;
  return <SearchForm key={JSON.stringify([tenant,user?.email])} tenant={tenant}
                     initialHash={initialHash} onDigest={onDigest} prevalence={prevalence} />;
}
