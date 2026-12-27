// Entry point for home-warden's admin web UI (#55 / #68 / #69 / #70).
//
// Still intentionally framework-free: plain DOM + fetch keeps the first UI
// issues small and inspectable while the backend contract settles.

// Injected by web/build.mjs's esbuild `define` at build time from
// `git rev-parse --short HEAD`; falls back to "unknown" if `.git` isn't
// available (e.g. a packaged checkout).
declare const __COMMIT_SHA__: string;

type AppView = "about" | "catalog" | "dns" | "health" | "infrastructure" | "pki" | "settings";
type CatalogAction = "create" | "delete" | "update";
type ServiceKind = "proxy" | "static";
type SessionResponse = {
  authenticated: true;
  username: string;
};

type JsonPrimitive = boolean | null | number | string;
type JsonValue = JsonObject | JsonPrimitive | JsonValue[];
type JsonObject = { [key: string]: JsonValue };
type ManagedBy = JsonObject;
type StaticConfig = JsonObject & {
  listing_path?: null | string;
  root: string;
};
type HealthConfig = JsonObject & {
  expect?: "2xx" | "non-5xx";
  path: string;
};
type UpstreamConfig = JsonObject & {
  host: string;
  path?: string;
  port: number;
  scheme?: "http" | "https";
};
type ServiceEntry = JsonObject & {
  allow_cidrs?: null | string[];
  client_cert?: JsonObject | null;
  forward_client_cert?: boolean | null;
  forward_client_ip?: boolean | null;
  forward_host_header?: boolean | null;
  gzip?: boolean | null;
  health?: HealthConfig | null;
  kind: ServiceKind;
  managed_by?: ManagedBy | null;
  name: string;
  public_paths?: null | string[];
  server_name: string;
  static?: null | StaticConfig;
  upstream?: null | UpstreamConfig;
  websocket?: boolean | null;
};
type StreamUpstreamConfig = JsonObject & {
  host: string;
  port: number;
};
type StreamEntry = JsonObject & {
  listen_port: number;
  managed_by?: ManagedBy | null;
  name: string;
  upstream: StreamUpstreamConfig;
};
type CatalogEntityKind = "service" | "stream";
type CatalogMutationRequest = {
  action: CatalogAction;
  name?: string;
  service?: JsonObject;
  target?: CatalogEntityKind;
};
type PreviewResponse = {
  can_apply: boolean;
  diff: string;
  gixy: {
    exit_code: number | null;
    output: string;
    status: "error" | "findings" | "ok";
  };
  nginx_test: {
    exit_code: number | null;
    ok: boolean;
    output: string;
    status: "failed" | "ok" | "unavailable";
  };
  rendered: string;
};
type ApplyResponse = {
  deleted_name?: string;
  preview: PreviewResponse;
  service?: ServiceEntry;
  stream?: StreamEntry;
};
type HostHealthSettingsOut = Record<string, boolean | number | string> & {
  alert_to: string;
  effective_alert_to: string;
  environment_overrides: boolean;
  network_passes: number;
  problem?: string;
};
type InfraHealthSettingsOut = {
  alert_to: string;
  effective_alert_to: string;
  environment_overrides: boolean;
};
type SmtpConfigOut = {
  from_address: string;
  from_display_name: string;
  host: string;
  mail_domain: string;
  password_configured: boolean;
  port: number;
  send_ready: boolean;
  username: string;
};
type SmtpConfigIn = {
  from_address: string;
  from_display_name: string;
  host: string;
  mail_domain: string;
  password: null | string;
  port: number;
  username: string;
};
type SmtpTestEmailIn = SmtpConfigIn & { to_address: string };
type SmtpTestEmailOut = {
  message: string;
  ok: boolean;
};
type SmtpSettingsState = {
  deleting: boolean;
  error: string | null;
  existing: null | SmtpConfigOut;
  // The saved settings could not be read: whether any are saved is unknown, so the page must not say none are.
  existingUnknown: boolean;
  loading: boolean;
  message: string | null;
  saving: boolean;
  // The relay smtp.<domain> found when nothing is saved: offered in the form, never saved by itself.
  suggestion: null | SmtpSuggestion;
  suggestionReason: null | string;
  testPassed: boolean;
  testing: boolean;
};
type SmtpSuggestion = {
  banner: string;
  from_address: string;
  host: string;
  mail_domain: string;
  port: number;
};
type SmtpSuggestionResponse = {
  reason: string;
  suggestion: null | SmtpSuggestion;
  tried: string[];
};
type ClientCertMode = "" | "off" | "optional" | "required";
type UnitScope = "" | "system" | "user";
type FormState = {
  allowCidrs: string;
  clientCertAllowCn: string;
  clientCertCaBundle: string;
  clientCertCrl: string;
  clientCertMode: ClientCertMode;
  clientCertVerifyDepth: string;
  forwardClientCert: boolean;
  forwardClientIp: boolean;
  forwardHostHeader: boolean;
  gzipDisabled: boolean;
  healthExpect: "2xx" | "non-5xx";
  healthPath: string;
  kind: ServiceKind;
  managedByScope: UnitScope;
  managedByUnitScopes: UnitScope[];
  name: string;
  serverName: string;
  staticListingPath: string;
  staticRoot: string;
  upstreamHost: string;
  upstreamPath: string;
  upstreamPort: string;
  upstreamScheme: "http" | "https";
  websocket: boolean;
};
type StreamFormState = {
  listenPort: string;
  managedByScope: UnitScope;
  managedByUnitScopes: UnitScope[];
  name: string;
  upstreamHost: string;
  upstreamPort: string;
};
type CatalogState = {
  activeEntity: CatalogEntityKind;
  applying: boolean;
  error: string | null;
  form: FormState;
  loading: boolean;
  loadingStreams: boolean;
  message: string | null;
  originalService: ServiceEntry | null;
  originalStream: StreamEntry | null;
  preview: PreviewResponse | null;
  previewRequest: CatalogMutationRequest | null;
  services: ServiceEntry[];
  streamForm: StreamFormState;
  streams: StreamEntry[];
};
type CertificateEntry = {
  days_left: null | number;
  detail: string;
  findings: string[];
  key_type: null | string;
  name: string;
  not_after: null | string;
  sans: string[];
  services: string[];
  sources: string[];
  status: "fail" | "ok";
};
type CertificatesResponse = {
  certbot_domains_configured: boolean;
  certificates: CertificateEntry[];
  healthy: boolean;
};
type DashboardState = {
  certificates: CertificatesResponse | null;
  certificatesError: null | string;
  data: HealthResponse | null;
  error: string | null;
  lastUpdatedLabel: string | null;
  loading: boolean;
  refreshing: boolean;
};
type HealthCheck = {
  detail: string;
  dimension: "cert" | "client_cert" | "coverage" | "dns" | "local_dns" | "runtime" | "upstream";
  not_after: null | string;
  service: string;
  status: "fail" | "ok" | "skip";
};
type HealthGroup = {
  checks: Record<Exclude<HealthCheck["dimension"], "coverage">, HealthCheck | null>;
  service: string;
};
type HealthResponse = {
  checks: HealthCheck[];
  healthy: boolean;
};
type DnsRecordEntry = {
  content: null | string;
  proxied?: boolean;
  ttl: null | number;
  type: string;
};
type DnsRecordSetStatus = "error" | "missing" | "not_applicable" | "not_configured" | "ok";
type DnsRecordSet = {
  detail: null | string;
  records: DnsRecordEntry[] | null;
  status: DnsRecordSetStatus;
};
type DnsServiceEntry = {
  external: DnsRecordSet;
  local: DnsRecordSet;
  name: string;
  server_name: null | string;
  upstream_host: null | string;
};
type DnsRecordsResponse = {
  services: DnsServiceEntry[];
};
// The role of the rows describing the machine home-warden runs on (app/infra_host_resources.py).
const HOST_RESOURCES_ROLE = "host-resources";

type InfraCheck = {
  address: string;
  detail: string;
  level?: string;
  next_alarm_epoch?: number;
  resend_seconds?: number;
  role: string;
  status: "fail" | "ok" | "skip";
};
type InfraResponse = {
  checks: InfraCheck[];
  healthy: boolean;
  problems: string[];
};
type AgreementCheck = {
  check: string;
  detail: string;
  status: "fail" | "ok" | "skip";
};
type AgreementResponse = {
  checks: AgreementCheck[];
  healthy: boolean;
};
type InfraViewState = {
  agreement: AgreementResponse | null;
  agreementError: string | null;
  agreementPending: boolean;
  data: InfraResponse | null;
  error: string | null;
  loading: boolean;
  refreshing: boolean;
};
type DynamicDnsRecordOptions = {
  families: string;
  ipv6_peer: string;
  ipv6_peer_port: number;
  name: string;
};
type DynamicDnsConfigOut = {
  enabled: boolean;
  ipv6: boolean;
  names: string[];
  records: DynamicDnsRecordOptions[];
  router_status_url: string;
  ttl: number;
};
type DynamicDnsNameOut = {
  a: string;
  aaaa: string;
  detail: string;
  ipv6: string;
  ipv6_source: string;
  name: string;
};
type DynamicDnsStateOut = {
  checked_at: string;
  checked_at_display: string;
  enabled: boolean;
  error: string;
  ipv4: string;
  ipv6: string;
  ipv6_note: string;
  names: DynamicDnsNameOut[];
  ok: boolean;
  ttl: number;
};
type DnsViewState = {
  data: DnsRecordsResponse | null;
  dynamic: DynamicDnsStateOut | null;
  dynamicError: string | null;
  dynamicLoading: boolean;
  error: string | null;
  loading: boolean;
  refreshing: boolean;
};
type PkiCaStatus = {
  cn: null | string;
  days_remaining: null | number;
  expires: null | string;
  fingerprint: null | string;
  reasons: string[];
  status: string;
};
type PkiCertificate = {
  cn: null | string;
  days_remaining: null | number;
  expires: null | string;
  fingerprint: null | string;
  health: string;
  kind: null | string;
  reasons: string[];
  revoked_at: null | string;
  serial: null | string;
  state: null | string;
  superseded_by: null | string;
};
type PkiCrlStatus = {
  days_remaining: null | number;
  next_update: null | string;
  reasons: string[];
  status: string;
  this_update: null | string;
};
type PkiVhost = {
  allow_cn: null | string[];
  mode: null | string;
  name: string;
  server_name: null | string;
  verify_depth: null | number;
};
type PkiStatusResponse = {
  ca: PkiCaStatus | null;
  certificates: PkiCertificate[];
  crl: PkiCrlStatus | null;
  detail: null | string;
  status: string;
  vhosts: PkiVhost[];
};
type PkiViewState = {
  data: PkiStatusResponse | null;
  error: string | null;
  loading: boolean;
  refreshing: boolean;
};

const appPath = "/";
const appCopyright = "Copyright © 2026 Henrique Andrade";
const appLicense = "MIT License";
const appLogo = "🛡️";
const appRepoUrl = "https://github.com/the-hcma/home-warden";
const appVersion = "0.1.0";
const healthPollIntervalMs = 30_000;
const loginPath = "/login";

function appendCheckbox(
  form: HTMLFormElement,
  labelText: string,
  checked: boolean,
  onChange: (checked: boolean) => void,
): void {
  const input = document.createElement("input");
  const label = document.createElement("label");

  input.checked = checked;
  input.type = "checkbox";
  input.addEventListener("change", () => {
    onChange(input.checked);
  });

  label.append(input, document.createTextNode(` ${labelText}`));
  form.append(label, document.createElement("br"));
}

function appendManagedByScopes(
  form: HTMLFormElement,
  managedBy: ManagedBy | null | undefined,
  singular: UnitScope,
  unitScopes: readonly UnitScope[],
  onSingular: (value: UnitScope) => void,
  onUnit: (index: number, value: UnitScope) => void,
): boolean {
  if (managedBy === undefined || managedBy === null) {
    return false;
  }
  let shown = false;
  const unit = managedBy["unit"];
  if (typeof unit === "string" && unit.trim() !== "") {
    appendUnitScopeSelect(form, `Scope for ${unit} (managed_by.scope)`, singular, onSingular);
    shown = true;
  }
  const units = managedBy["units"];
  if (Array.isArray(units)) {
    for (let index = 0; index < units.length; index += 1) {
      const item = units[index];
      if (item === undefined || typeof item !== "object" || item === null || Array.isArray(item)) {
        continue;
      }
      const name = item["unit"];
      if (typeof name !== "string" || name.trim() === "") {
        continue;
      }
      const current = unitScopes[index] ?? "";
      appendUnitScopeSelect(
        form,
        `Scope for ${name} (managed_by.units[${String(index)}].scope)`,
        current,
        (value) => {
          onUnit(index, value);
        },
      );
      shown = true;
    }
  }
  return shown;
}

function appendTextArea(
  form: HTMLFormElement,
  labelText: string,
  value: string,
  onChange: (value: string) => void,
): void {
  const label = document.createElement("label");
  const textarea = document.createElement("textarea");

  label.textContent = labelText;
  textarea.rows = 4;
  textarea.value = value;
  textarea.addEventListener("input", () => {
    onChange(textarea.value);
  });

  form.append(label, document.createElement("br"), textarea, document.createElement("br"));
}

let appendTextInputSeq = 0;

function appendTextInput(
  form: HTMLFormElement,
  labelText: string,
  value: string,
  onChange: (value: string) => void,
  type = "text",
): HTMLInputElement {
  const input = document.createElement("input");
  const label = document.createElement("label");
  const inputId = `hw-input-${String(++appendTextInputSeq)}`;

  input.id = inputId;
  input.type = type;
  input.value = value;
  input.addEventListener("input", () => {
    onChange(input.value);
  });

  label.htmlFor = inputId;
  label.textContent = labelText;
  form.append(label, document.createElement("br"), input, document.createElement("br"));
  return input;
}

function appendUnitScopeSelect(
  form: HTMLFormElement,
  labelText: string,
  value: UnitScope,
  onChange: (value: UnitScope) => void,
): void {
  const label = document.createElement("label");
  const select = document.createElement("select");

  label.textContent = labelText;
  select.append(new Option("not set", ""), new Option("system", "system"), new Option("user", "user"));
  select.value = value;
  select.addEventListener("change", () => {
    onChange(asUnitScope(select.value));
  });
  label.append(document.createElement("br"), select);
  form.append(label, document.createElement("br"));
}

async function applyCatalogMutation(request: CatalogMutationRequest): Promise<ApplyResponse> {
  return fetchJson<ApplyResponse>("/catalog/apply", {
    body: JSON.stringify(request),
    headers: { "Content-Type": "application/json" },
    method: "POST",
  });
}

function applyManagedByScopes(managedBy: ManagedBy, singular: UnitScope, unitScopes: readonly UnitScope[]): void {
  const unit = managedBy["unit"];
  if (typeof unit === "string" && unit.trim() !== "") {
    writeUnitScope(managedBy, singular);
  }
  const units = managedBy["units"];
  if (!Array.isArray(units)) {
    return;
  }
  for (let index = 0; index < units.length; index += 1) {
    const item = units[index];
    const scope = unitScopes[index];
    if (
      item === undefined ||
      typeof item !== "object" ||
      item === null ||
      Array.isArray(item) ||
      scope === undefined
    ) {
      continue;
    }
    writeUnitScope(item, scope);
  }
}

function asUnitScope(value: string): UnitScope {
  return value === "system" || value === "user" ? value : "";
}

function blankFormState(): FormState {
  return {
    allowCidrs: "",
    clientCertAllowCn: "",
    clientCertCaBundle: "",
    clientCertCrl: "",
    clientCertMode: "",
    clientCertVerifyDepth: "",
    forwardClientCert: false,
    forwardClientIp: false,
    forwardHostHeader: false,
    gzipDisabled: false,
    healthExpect: "2xx",
    healthPath: "",
    kind: "proxy",
    managedByScope: "",
    managedByUnitScopes: [],
    name: "",
    serverName: "",
    staticListingPath: "",
    staticRoot: "",
    upstreamHost: "",
    upstreamPath: "/",
    upstreamPort: "8080",
    upstreamScheme: "http",
    websocket: false,
  };
}

function blankStreamFormState(): StreamFormState {
  return {
    listenPort: "",
    managedByScope: "",
    managedByUnitScopes: [],
    name: "",
    upstreamHost: "",
    upstreamPort: "",
  };
}

function buildStreamFromForm(form: StreamFormState, base: StreamEntry | null): StreamEntry {
  const stream: StreamEntry = {
    listen_port: Number(form.listenPort),
    name: form.name.trim(),
    upstream: {
      host: form.upstreamHost.trim(),
      port: Number(form.upstreamPort),
    },
  };
  if (base?.managed_by) {
    const managedBy = cloneJson(base.managed_by);
    applyManagedByScopes(managedBy, form.managedByScope, form.managedByUnitScopes);
    stream.managed_by = managedBy;
  }
  return stream;
}

function streamToFormState(stream: StreamEntry): StreamFormState {
  const scopes = scopesFromManagedBy(stream.managed_by);
  return {
    listenPort: String(stream.listen_port),
    managedByScope: scopes.scope,
    managedByUnitScopes: scopes.unitScopes,
    name: stream.name,
    upstreamHost: stream.upstream.host,
    upstreamPort: String(stream.upstream.port),
  };
}

function buildServiceFromForm(form: FormState, base: ServiceEntry | null, forUpdate: boolean): ServiceEntry {
  const service = base ? cloneJson(base) : ({} as ServiceEntry);

  service.kind = form.kind;
  service.name = form.name.trim();
  service.server_name = form.serverName.trim();

  if (form.kind === "proxy") {
    if (forUpdate) {
      service.static = null;
    } else {
      delete service.static;
    }
    // The editor never edits public_paths, so a proxy save never sends it: a snapshot opened before another operator
    // narrowed the list would otherwise restore the older, wider one (the server keeps the stored value when absent).
    delete service.public_paths;
    service.upstream = {
      ...(service.upstream ?? {}),
      host: form.upstreamHost.trim(),
      path: form.upstreamPath.trim() || "/",
      port: Number(form.upstreamPort),
      scheme: form.upstreamScheme,
    };
    if (form.healthPath.trim()) {
      service.health = { expect: form.healthExpect, path: form.healthPath.trim() };
    } else if (forUpdate && base?.health != null) {
      // Only an editor that opened a service with a health policy may delete it: a snapshot without the field must
      // not send a deletion that would revoke a policy another operator saved since (#380).
      service.health = null;
    } else {
      delete service.health;
    }
  } else {
    if (forUpdate) {
      service.upstream = null;
    } else {
      delete service.upstream;
    }
    // A static service cannot carry a health policy (the server rejects one), so a switch to static always clears it.
    if (forUpdate) {
      service.health = null;
    } else {
      delete service.health;
    }
    // Likewise public_paths belongs to a proxy service only; the editor has no control for it, so it is cleared here.
    if (forUpdate) {
      service.public_paths = null;
    } else {
      delete service.public_paths;
    }
    const staticConfig: StaticConfig = {
      ...(service.static ?? {}),
      root: form.staticRoot.trim(),
    };
    service.static = staticConfig;
    if (form.staticListingPath.trim()) {
      staticConfig.listing_path = form.staticListingPath.trim();
    } else if (forUpdate) {
      staticConfig.listing_path = null;
    } else {
      delete staticConfig.listing_path;
    }
  }

  if (form.allowCidrs.trim()) {
    service.allow_cidrs = parseListField(form.allowCidrs);
  } else if (forUpdate) {
    service.allow_cidrs = null;
  } else {
    delete service.allow_cidrs;
  }

  if (form.clientCertMode) {
    const hadClientCert = base?.client_cert !== undefined;
    const clientCert: JsonObject = { ...(service.client_cert ?? {}), mode: form.clientCertMode };
    const allowCn = parseListField(form.clientCertAllowCn);
    const depth = form.clientCertVerifyDepth.trim();
    // A non-numeric depth goes through as text so the server's own
    // validation error explains it; Number() would send NaN, i.e. null,
    // which deletes the field instead.
    const optional: [string, JsonValue | undefined][] = [
      ["allow_cn", allowCn.length > 0 ? allowCn : undefined],
      ["ca_bundle", form.clientCertCaBundle.trim() || undefined],
      ["crl", form.clientCertCrl.trim() || undefined],
      ["verify_depth", depth === "" ? undefined : /^\d+$/u.test(depth) ? Number(depth) : depth],
    ];
    for (const [key, value] of optional) {
      if (value !== undefined) {
        clientCert[key] = value;
      } else if (forUpdate && hadClientCert) {
        clientCert[key] = null;
      } else {
        delete clientCert[key];
      }
    }
    service.client_cert = clientCert;
  } else if (forUpdate) {
    service.client_cert = null;
  } else {
    delete service.client_cert;
  }

  if (form.kind !== "proxy") {
    // The backend accepts forward_client_cert only on a proxy service. A checkbox left checked after a kind
    // switch must not be written onto a static service.
    if (forUpdate && base?.forward_client_cert != null) {
      service.forward_client_cert = null;
    } else {
      delete service.forward_client_cert;
    }
  } else if (form.forwardClientCert) {
    service.forward_client_cert = true;
  } else if (forUpdate && base?.forward_client_cert != null) {
    // Only an editor that opened a service with this field may clear it: a snapshot without the field must not
    // delete a value another operator saved since.
    service.forward_client_cert = null;
  } else {
    delete service.forward_client_cert;
  }

  if (form.forwardClientIp) {
    service.forward_client_ip = true;
  } else if (forUpdate) {
    service.forward_client_ip = null;
  } else {
    delete service.forward_client_ip;
  }

  if (form.forwardHostHeader) {
    service.forward_host_header = true;
  } else if (forUpdate) {
    service.forward_host_header = null;
  } else {
    delete service.forward_host_header;
  }

  if (form.gzipDisabled) {
    service.gzip = false;
  } else if (forUpdate) {
    service.gzip = null;
  } else {
    delete service.gzip;
  }

  if (form.websocket) {
    service.websocket = true;
  } else if (forUpdate) {
    service.websocket = null;
  } else {
    delete service.websocket;
  }

  if (service.managed_by) {
    applyManagedByScopes(service.managed_by, form.managedByScope, form.managedByUnitScopes);
  }

  return service;
}

function buildStatusBadge(status: HealthCheck["status"]): HTMLElement {
  const badge = document.createElement("span");

  badge.textContent = status.toUpperCase();
  badge.classList.add("badge");
  styleStatusBadge(badge, status);
  return badge;
}

function cloneJson<T extends JsonValue>(value: T): T {
  return structuredClone(value);
}

// The certificate list is a read of the live directory; a response that stalls longer than this is a failure, so the
// refresh controls are released and the error shown instead of hanging.
const CERTIFICATES_TIMEOUT_MS = 30_000;
const HOSTNAME_PATTERN = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;
// Settings and last-check reads are local; a stall longer than this releases the card instead of hanging.
const DYNAMIC_DNS_TIMEOUT_MS = 15_000;
const INFRA_HEALTH_SETTINGS_TIMEOUT_MS = 15_000;
const HOST_HEALTH_SETTINGS_TIMEOUT_MS = 15_000;
const MS_PER_SECOND = 1_000;
const HOST_HEALTH_LEVELS = ["warning", "high", "critical"] as const;
// What each group of limits is called, and how many of its stored units make one shown unit.
const HOST_HEALTH_GROUPS = [
  { group: "disk", label: "Disk and inodes used (%)", scale: 1 },
  { group: "cpu", label: "CPU load per core (15 minutes)", scale: 1 },
  { group: "network", label: "Network rate (MB/s)", scale: 1_000_000 },
  { group: "resend", label: "Repeat the alarm every (hours)", scale: 3600 },
] as const;
// The server probes the services concurrently, so with nothing answering (the case this page exists to show) it takes
// about the longest service's addresses x CATALOG_HEALTH_TIMEOUT_SEC (5 s by default). nginx cuts a proxied request
// off at 60 s unless proxy_read_timeout says otherwise, so this stays just under it: the browser then reports a timeout
// itself and releases "Check now" with the last good result kept, and not a bare 504.
const INFRASTRUCTURE_TIMEOUT_MS = 55_000;
// The server bounds its relay search at 10 s; a response later than this is lost, and the form never waits on it.
const SMTP_SUGGESTION_TIMEOUT_MS = 15_000;

function renderDomainLink(domain: null | string, fallback: string): Node {
  const trimmed = domain?.trim();
  if (!trimmed) {
    return document.createTextNode(fallback);
  }

  // home-warden terminates TLS for every proxied/static service, so a bare
  // server_name/domain is always reachable over https.
  const link = document.createElement("a");
  link.href = `https://${trimmed}`;
  link.rel = "noopener noreferrer";
  link.target = "_blank";
  link.textContent = trimmed;
  return link;
}

async function errorMessage(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as { detail?: unknown };
    if (typeof body.detail === "string" && body.detail) {
      return body.detail;
    }
  } catch {
    // Ignore non-JSON error bodies and fall back to the status text.
  }
  return response.statusText || "Request failed";
}

async function fetchJson<T>(path: string, init: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    credentials: "same-origin",
  });
  if (!response.ok) {
    throw new Error(await errorMessage(response));
  }
  return (await response.json()) as T;
}

// `run_all` reports a TCP `streams[]` entry as `stream:<name>`; it has no server_name, TLS or client_cert of its own.
function isStream(service: string): boolean {
  return service.startsWith("stream:");
}

function groupHealthChecks(checks: HealthCheck[]): HealthGroup[] {
  const groups = new Map<string, HealthGroup>();

  for (const check of checks) {
    // Coverage is a property of the nginx config, not of a catalog service. A forgotten name has no cert/DNS/upstream
    // row; renderCoverage lists it on its own so the other cells don't read "No check returned."
    if (check.dimension === "coverage") {
      continue;
    }
    let group = groups.get(check.service);
    if (!group) {
      group = {
        checks: {
          cert: null,
          client_cert: null,
          dns: null,
          local_dns: null,
          runtime: null,
          upstream: null,
        },
        service: check.service,
      };
      groups.set(check.service, group);
    }
    group.checks[check.dimension] = check;
  }

  return Array.from(groups.values()).sort((left, right) => left.service.localeCompare(right.service));
}

async function login(username: string, password: string): Promise<void> {
  await fetchJson<{ authenticated: true; username: string }>("/auth/login", {
    body: JSON.stringify({ password, username }),
    headers: { "Content-Type": "application/json" },
    method: "POST",
  });
}

async function logout(): Promise<void> {
  const response = await fetch("/auth/logout", {
    credentials: "same-origin",
    method: "POST",
  });
  if (!response.ok) {
    // Don't navigate to /login on a failed logout -- the session cookie is
    // still valid server-side, so /login would just 303 straight back to
    // "/" with no indication anything went wrong.
    throw new Error(await errorMessage(response));
  }
  window.location.assign(loginPath);
}

function mountAboutPanel(root: HTMLElement, username: string): () => void {
  const card = document.createElement("div");
  const heading = document.createElement("h2");
  const description = document.createElement("p");
  const facts = document.createElement("p");
  const repoLink = document.createElement("a");
  const licenseLink = document.createElement("a");
  const commitLink = document.createElement("a");

  heading.textContent = `${appLogo} home-warden`;
  description.textContent =
    "A self-hosted nginx reverse proxy + certbot runner for home services, managed through this admin UI.";

  repoLink.href = appRepoUrl;
  repoLink.rel = "noopener noreferrer";
  repoLink.target = "_blank";
  repoLink.textContent = appRepoUrl.replace("https://", "");

  licenseLink.href = `${appRepoUrl}/blob/main/LICENSE`;
  licenseLink.rel = "noopener noreferrer";
  licenseLink.target = "_blank";
  licenseLink.textContent = appLicense;

  const commitSha = __COMMIT_SHA__;
  const commitNode: Node = document.createTextNode(commitSha);
  if (commitSha !== "unknown") {
    commitLink.href = `${appRepoUrl}/commit/${commitSha}`;
    commitLink.rel = "noopener noreferrer";
    commitLink.target = "_blank";
    commitLink.textContent = commitSha;
  }

  facts.append(
    `Version ${appVersion} (`,
    commitSha === "unknown" ? commitNode : commitLink,
    `)`,
    document.createElement("br"),
    "Repository: ",
    repoLink,
    document.createElement("br"),
    "License: ",
    licenseLink,
    document.createElement("br"),
    appCopyright,
    document.createElement("br"),
    `Signed in as ${username}.`,
  );

  card.append(heading, description, facts);
  styleSection(card);
  root.replaceChildren(card);

  return () => {
    root.replaceChildren();
  };
}

function mountAppShell(root: HTMLElement): void {
  renderAppShell(root).catch((error: unknown) => {
    // readSession()/logout() throw on a 500/503 or a dropped connection --
    // without this catch the rejection was silently swallowed, leaving the
    // operator staring at an empty #app with no message and no redirect.
    console.error("home-warden: failed to render app shell", error);
    const message = error instanceof Error ? error.message : "Failed to load session";
    const errorNode = document.createElement("p");
    errorNode.classList.add("error-banner");
    errorNode.textContent = message;
    root.replaceChildren(errorNode);
  });
}

function mountCatalogManager(root: HTMLElement): () => void {
  const state: CatalogState = {
    activeEntity: "service",
    applying: false,
    error: null,
    form: blankFormState(),
    loading: true,
    loadingStreams: true,
    message: null,
    originalService: null,
    originalStream: null,
    preview: null,
    previewRequest: null,
    services: [],
    streamForm: blankStreamFormState(),
    streams: [],
  };
  let actionsHost: HTMLDivElement | null = null;
  let disposed = false;
  let previewHost: HTMLElement | null = null;

  render();
  void refreshServices().finally(() => {
    safeRender();
  });
  void refreshStreams().finally(() => {
    safeRender();
  });

  return () => {
    disposed = true;
    root.replaceChildren();
  };

  async function applyCurrentPreview(): Promise<void> {
    if (state.applying || !state.previewRequest || disposed) {
      return;
    }

    const target = state.previewRequest.target ?? "service";
    state.applying = true;
    state.error = null;
    state.message = "Applying catalog change…";
    safeRender();
    try {
      const result = await applyCatalogMutation(state.previewRequest);
      if (disposed) {
        return;
      }
      if (result.deleted_name) {
        if (target === "stream") {
          resetStreamEditor();
        } else {
          resetEditor();
        }
        state.message = `Deleted ${result.deleted_name}.`;
      } else if (result.stream) {
        invalidatePreview();
        state.streamForm = streamToFormState(result.stream);
        state.message = `Applied ${result.stream.name}.`;
        state.originalStream = result.stream;
      } else if (result.service) {
        invalidatePreview();
        state.form = serviceToFormState(result.service);
        state.message = `Applied ${result.service.name}.`;
        state.originalService = result.service;
      } else {
        invalidatePreview();
        state.message = "Applied catalog change.";
      }
      const refreshPromise = target === "stream" ? refreshStreams() : refreshServices();
      safeRender();
      await refreshPromise;
      if (disposed) {
        return;
      }
    } catch (error: unknown) {
      if (disposed) {
        return;
      }
      state.error = error instanceof Error ? error.message : "Apply failed";
    } finally {
      state.applying = false;
    }
    safeRender();
  }

  function beginCreate(): void {
    if (disposed) {
      return;
    }
    state.error = null;
    state.message = "Creating a new service.";
    resetEditor();
    safeRender();
  }

  function beginCreateStream(): void {
    if (disposed) {
      return;
    }
    state.error = null;
    state.message = "Creating a new stream.";
    resetStreamEditor();
    safeRender();
  }

  async function beginDelete(name: string): Promise<void> {
    if (disposed) {
      return;
    }
    state.activeEntity = "service";
    state.error = null;
    state.message = `Previewing deletion of ${name}…`;
    invalidatePreview();
    safeRender();

    try {
      const request: CatalogMutationRequest = { action: "delete", name, target: "service" };
      const preview = await previewCatalogMutation(request);
      if (disposed) {
        return;
      }
      state.message = `Preview ready for deleting ${name}.`;
      state.preview = preview;
      state.previewRequest = request;
    } catch (error: unknown) {
      if (disposed) {
        return;
      }
      state.error = error instanceof Error ? error.message : "Preview failed";
    }
    safeRender();
  }

  async function beginDeleteStream(name: string): Promise<void> {
    if (disposed) {
      return;
    }
    state.activeEntity = "stream";
    state.error = null;
    state.message = `Previewing deletion of ${name}…`;
    invalidatePreview();
    safeRender();

    try {
      const request: CatalogMutationRequest = { action: "delete", name, target: "stream" };
      const preview = await previewCatalogMutation(request);
      if (disposed) {
        return;
      }
      state.message = `Preview ready for deleting ${name}.`;
      state.preview = preview;
      state.previewRequest = request;
    } catch (error: unknown) {
      if (disposed) {
        return;
      }
      state.error = error instanceof Error ? error.message : "Preview failed";
    }
    safeRender();
  }

  async function beginEdit(name: string): Promise<void> {
    if (disposed) {
      return;
    }
    state.activeEntity = "service";
    state.error = null;
    state.message = `Loading ${name}…`;
    invalidatePreview();
    safeRender();

    try {
      const service = await readCatalogService(name);
      if (disposed) {
        return;
      }
      state.form = serviceToFormState(service);
      state.message = `Editing ${name}.`;
      state.originalService = service;
    } catch (error: unknown) {
      if (disposed) {
        return;
      }
      state.error = error instanceof Error ? error.message : "Failed to load service";
    }
    safeRender();
  }

  async function beginEditStream(name: string): Promise<void> {
    if (disposed) {
      return;
    }
    state.activeEntity = "stream";
    state.error = null;
    state.message = `Loading ${name}…`;
    invalidatePreview();
    safeRender();

    try {
      const stream = await readCatalogStream(name);
      if (disposed) {
        return;
      }
      state.streamForm = streamToFormState(stream);
      state.message = `Editing ${name}.`;
      state.originalStream = stream;
    } catch (error: unknown) {
      if (disposed) {
        return;
      }
      state.error = error instanceof Error ? error.message : "Failed to load stream";
    }
    safeRender();
  }

  function invalidatePreview(): void {
    state.preview = null;
    state.previewRequest = null;
  }

  function markPreviewStale(): void {
    const hadPreview = state.preview !== null || state.previewRequest !== null;
    invalidatePreview();
    if (hadPreview) {
      state.message = "Form changed — preview again before applying.";
      refreshCatalogChrome();
    }
  }

  async function previewCurrentForm(): Promise<void> {
    if (disposed) {
      return;
    }
    state.activeEntity = "service";
    state.error = null;
    state.message = "Rendering preview…";
    invalidatePreview();
    safeRender();

    try {
      const nextService = buildServiceFromForm(state.form, state.originalService, state.originalService !== null);
      const request: CatalogMutationRequest = state.originalService
        ? { action: "update", name: state.originalService.name, service: nextService, target: "service" }
        : { action: "create", service: nextService, target: "service" };
      const preview = await previewCatalogMutation(request);
      if (disposed) {
        return;
      }
      state.message = `Preview ready for ${nextService.name || "this service"}.`;
      state.preview = preview;
      state.previewRequest = request;
    } catch (error: unknown) {
      if (disposed) {
        return;
      }
      state.error = error instanceof Error ? error.message : "Preview failed";
    }
    safeRender();
  }

  async function previewCurrentStreamForm(): Promise<void> {
    if (disposed) {
      return;
    }
    state.activeEntity = "stream";
    state.error = null;
    state.message = "Rendering preview…";
    invalidatePreview();
    safeRender();

    try {
      const nextStream = buildStreamFromForm(state.streamForm, state.originalStream);
      const request: CatalogMutationRequest = state.originalStream
        ? { action: "update", name: state.originalStream.name, service: nextStream, target: "stream" }
        : { action: "create", service: nextStream, target: "stream" };
      const preview = await previewCatalogMutation(request);
      if (disposed) {
        return;
      }
      state.message = `Preview ready for ${nextStream.name || "this stream"}.`;
      state.preview = preview;
      state.previewRequest = request;
    } catch (error: unknown) {
      if (disposed) {
        return;
      }
      state.error = error instanceof Error ? error.message : "Preview failed";
    }
    safeRender();
  }

  async function refreshServices(): Promise<void> {
    state.loading = true;
    state.error = null;
    try {
      const services = await readCatalogServices();
      if (disposed) {
        return;
      }
      state.services = services;
    } catch (error: unknown) {
      if (disposed) {
        return;
      }
      state.error = error instanceof Error ? error.message : "Failed to load services";
      state.services = [];
    }
    state.loading = false;
  }

  async function refreshStreams(): Promise<void> {
    state.loadingStreams = true;
    state.error = null;
    try {
      const streams = await readCatalogStreams();
      if (disposed) {
        return;
      }
      state.streams = streams;
    } catch (error: unknown) {
      if (disposed) {
        return;
      }
      state.error = error instanceof Error ? error.message : "Failed to load streams";
      state.streams = [];
    }
    state.loadingStreams = false;
  }

  function refreshCatalogChrome(): void {
    if (disposed) {
      return;
    }

    const nextActions = renderActions();
    const nextPreview = renderPreviewSection();

    if (actionsHost) {
      actionsHost.replaceWith(nextActions);
    }
    if (previewHost) {
      previewHost.replaceWith(nextPreview);
    }
    actionsHost = nextActions;
    previewHost = nextPreview;
  }

  function render(): void {
    const actions = renderActions();
    const container = document.createElement("div");
    const editorSection = document.createElement("section");
    const layout = document.createElement("div");
    const listSection = document.createElement("section");
    const streamActions = renderStreamActions();
    const streamEditorSection = document.createElement("section");
    const streamLayout = document.createElement("div");
    const streamListSection = document.createElement("section");
    const previewSection = renderPreviewSection();

    editorSection.append(renderServiceEditor());
    listSection.append(renderServiceList());
    styleSection(editorSection);
    styleSection(listSection);

    layout.classList.add("catalog-layout");
    layout.append(listSection, editorSection);

    streamEditorSection.append(renderStreamEditor());
    streamListSection.append(renderStreamList());
    styleSection(streamEditorSection);
    styleSection(streamListSection);

    streamLayout.classList.add("catalog-layout");
    streamLayout.append(streamListSection, streamEditorSection);

    actionsHost = actions;
    previewHost = previewSection;
    container.append(actions, layout, streamActions, streamLayout, previewSection);
    root.replaceChildren(container);
  }

  function renderActions(): HTMLDivElement {
    const actions = document.createElement("div");
    const heading = document.createElement("h2");

    heading.textContent = "Service catalog";
    actions.append(heading);

    const addButton = document.createElement("button");
    addButton.textContent = "Add service";
    addButton.type = "button";
    addButton.addEventListener("click", () => {
      beginCreate();
    });
    actions.append(addButton);

    if (state.message) {
      const messageNode = document.createElement("p");
      messageNode.classList.add("message");
      messageNode.textContent = state.message;
      actions.append(messageNode);
    }
    if (state.error) {
      const errorNode = document.createElement("p");
      errorNode.classList.add("error-banner");
      errorNode.textContent = state.error;
      actions.append(errorNode);
    }

    return actions;
  }

  function renderStreamActions(): HTMLDivElement {
    const actions = document.createElement("div");
    const heading = document.createElement("h2");

    heading.textContent = "Streams (TCP passthrough)";
    actions.append(heading);

    const addButton = document.createElement("button");
    addButton.textContent = "Add stream";
    addButton.type = "button";
    addButton.addEventListener("click", () => {
      beginCreateStream();
    });
    actions.append(addButton);

    return actions;
  }

  function renderPreviewBlock(title: string, content: string, status: string): HTMLElement {
    const heading = document.createElement("h4");
    const pre = document.createElement("pre");
    const wrapper = document.createElement("div");

    heading.textContent = `${title} (${status})`;
    pre.textContent = content || "(empty)";
    pre.classList.add("code-block");
    wrapper.append(heading, pre);
    return wrapper;
  }

  function renderPreviewPane(): HTMLElement {
    const heading = document.createElement("h3");
    const section = document.createElement("div");

    heading.textContent = "Preview / diff";
    section.append(heading);

    if (!state.preview) {
      const placeholder = document.createElement("p");
      placeholder.textContent = "Preview a create, update, or delete to inspect the rendered diff and checks.";
      section.append(placeholder);
      return section;
    }

    const applyButton = document.createElement("button");
    applyButton.disabled = state.applying || !state.preview.can_apply || !state.previewRequest;
    applyButton.textContent = state.applying
      ? "Applying…"
      : state.preview.can_apply
        ? "Apply change"
        : "Apply blocked";
    applyButton.type = "button";
    applyButton.addEventListener("click", () => {
      void applyCurrentPreview();
    });

    const gateStatus = document.createElement("p");
    gateStatus.classList.add(state.preview.can_apply ? "status-ok" : "status-fail");
    gateStatus.textContent = state.preview.can_apply
      ? "nginx validation passed — apply is enabled."
      : "nginx validation failed or is unavailable — apply is disabled.";

    section.append(gateStatus, applyButton);
    section.append(
      renderPreviewBlock("nginx -t", state.preview.nginx_test.output, state.preview.nginx_test.status),
      renderPreviewBlock("Gixy-Next", state.preview.gixy.output, state.preview.gixy.status),
      renderPreviewBlock("Unified diff", state.preview.diff, state.preview.diff ? "changes" : "no changes"),
      renderPreviewBlock("Rendered candidate config", state.preview.rendered, "rendered"),
    );
    return section;
  }

  function renderPreviewSection(): HTMLElement {
    const previewSection = document.createElement("section");
    previewSection.append(renderPreviewPane());
    styleSection(previewSection);
    return previewSection;
  }

  function renderServiceEditor(): HTMLElement {
    const form = document.createElement("form");
    const heading = document.createElement("h3");
    const kindSelect = document.createElement("select");
    const previewButton = document.createElement("button");
    const section = document.createElement("div");

    heading.textContent = state.originalService ? `Edit ${state.originalService.name}` : "New service";
    section.append(heading);

    previewButton.textContent = state.originalService ? "Preview update" : "Preview create";
    previewButton.type = "submit";

    appendTextInput(form, "Name", state.form.name, (value) => {
      state.form.name = value;
      markPreviewStale();
    });
    appendTextInput(form, "Server name", state.form.serverName, (value) => {
      state.form.serverName = value;
      markPreviewStale();
    });

    const kindLabel = document.createElement("label");
    kindLabel.textContent = "Kind";
    kindSelect.append(new Option("proxy", "proxy"), new Option("static", "static"));
    kindSelect.value = state.form.kind;
    kindSelect.addEventListener("change", () => {
      state.form.kind = kindSelect.value === "static" ? "static" : "proxy";
      markPreviewStale();
      safeRender();
    });
    form.append(kindLabel, document.createElement("br"), kindSelect, document.createElement("br"));

    if (state.form.kind === "proxy") {
      appendTextInput(form, "Upstream host", state.form.upstreamHost, (value) => {
        state.form.upstreamHost = value;
        markPreviewStale();
      });
      appendTextInput(
        form,
        "Upstream port",
        state.form.upstreamPort,
        (value) => {
          state.form.upstreamPort = value;
          markPreviewStale();
        },
        "number",
      );
      appendTextInput(form, "Upstream path", state.form.upstreamPath, (value) => {
        state.form.upstreamPath = value;
        markPreviewStale();
      });

      const schemeLabel = document.createElement("label");
      const schemeSelect = document.createElement("select");
      schemeLabel.textContent = "Upstream scheme";
      schemeSelect.append(new Option("http", "http"), new Option("https", "https"));
      schemeSelect.value = state.form.upstreamScheme;
      schemeSelect.addEventListener("change", () => {
        state.form.upstreamScheme = schemeSelect.value === "https" ? "https" : "http";
        markPreviewStale();
      });
      form.append(schemeLabel, document.createElement("br"), schemeSelect, document.createElement("br"));

      appendTextInput(form, "Health path (health.path, optional)", state.form.healthPath, (value) => {
        state.form.healthPath = value;
        markPreviewStale();
      });
      const healthLabel = document.createElement("label");
      const healthSelect = document.createElement("select");
      healthLabel.append("Health expects (health.expect) ", healthSelect);
      healthSelect.append(new Option("2xx", "2xx"), new Option("anything but 5xx", "non-5xx"));
      healthSelect.value = state.form.healthExpect;
      healthSelect.addEventListener("change", () => {
        state.form.healthExpect = healthSelect.value === "non-5xx" ? "non-5xx" : "2xx";
        markPreviewStale();
      });
      form.append(healthLabel, document.createElement("br"));
    } else {
      appendTextInput(form, "Static root", state.form.staticRoot, (value) => {
        state.form.staticRoot = value;
        markPreviewStale();
      });
      appendTextInput(form, "Listing path", state.form.staticListingPath, (value) => {
        state.form.staticListingPath = value;
        markPreviewStale();
      });
    }

    appendTextArea(form, "Allow CIDRs (comma or newline separated)", state.form.allowCidrs, (value) => {
      state.form.allowCidrs = value;
      markPreviewStale();
    });
    const clientCertLabel = document.createElement("label");
    const clientCertSelect = document.createElement("select");
    clientCertLabel.textContent = "Client certificate (client_cert.mode)";
    clientCertSelect.append(
      new Option("not set", ""),
      new Option("off", "off"),
      new Option("optional", "optional"),
      new Option("required", "required"),
    );
    clientCertSelect.value = state.form.clientCertMode;
    clientCertSelect.addEventListener("change", () => {
      const mode = clientCertSelect.value;
      state.form.clientCertMode = mode === "off" || mode === "optional" || mode === "required" ? mode : "";
      markPreviewStale();
      safeRender();
    });
    form.append(clientCertLabel, document.createElement("br"), clientCertSelect, document.createElement("br"));
    if (state.form.clientCertMode) {
      appendTextInput(form, "Client CA bundle (client_cert.ca_bundle)", state.form.clientCertCaBundle, (value) => {
        state.form.clientCertCaBundle = value;
        markPreviewStale();
      });
      appendTextInput(form, "Client CRL (client_cert.crl)", state.form.clientCertCrl, (value) => {
        state.form.clientCertCrl = value;
        markPreviewStale();
      });
      appendTextArea(
        form,
        "Allowed CNs (client_cert.allow_cn, comma or newline separated; empty allows any certificate from the CA)",
        state.form.clientCertAllowCn,
        (value) => {
          state.form.clientCertAllowCn = value;
          markPreviewStale();
        },
      );
      appendTextInput(form, "Verify depth (client_cert.verify_depth)", state.form.clientCertVerifyDepth, (value) => {
        state.form.clientCertVerifyDepth = value;
        markPreviewStale();
      });
    }

    appendCheckbox(form, "Forward Host header", state.form.forwardHostHeader, (checked) => {
      state.form.forwardHostHeader = checked;
      markPreviewStale();
    });
    if (state.form.kind === "proxy") {
      appendCheckbox(form, "Forward client certificate (X-SSL-Client-DN)", state.form.forwardClientCert, (checked) => {
        state.form.forwardClientCert = checked;
        markPreviewStale();
      });
    }
    appendCheckbox(form, "Forward client IP (X-Forwarded-For)", state.form.forwardClientIp, (checked) => {
      state.form.forwardClientIp = checked;
      markPreviewStale();
    });
    appendCheckbox(form, "Disable gzip", state.form.gzipDisabled, (checked) => {
      state.form.gzipDisabled = checked;
      markPreviewStale();
    });
    appendCheckbox(form, "WebSocket upstream", state.form.websocket, (checked) => {
      state.form.websocket = checked;
      markPreviewStale();
    });

    const managedBy = state.originalService?.managed_by;
    const showedScopes = appendManagedByScopes(
      form,
      managedBy,
      state.form.managedByScope,
      state.form.managedByUnitScopes,
      (value) => {
        state.form.managedByScope = value;
        markPreviewStale();
      },
      (index, value) => {
        const next = state.form.managedByUnitScopes.slice();
        next[index] = value;
        state.form.managedByUnitScopes = next;
        markPreviewStale();
      },
    );
    if (managedBy) {
      const preserved = document.createElement("p");
      preserved.textContent = showedScopes
        ? "Host, unit names, repo, and note stay as they are. Set each unit's scope before preview."
        : "Advanced fields not shown here (managed_by) will be preserved on save.";
      form.append(preserved);
    }

    const cancelButton = document.createElement("button");
    cancelButton.textContent = state.originalService ? "Cancel edit" : "Reset form";
    cancelButton.type = "button";
    cancelButton.addEventListener("click", () => {
      resetEditor();
      safeRender();
    });

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void previewCurrentForm();
    });
    form.append(previewButton, document.createTextNode(" "), cancelButton);
    section.append(form);
    return section;
  }

  function renderStreamEditor(): HTMLElement {
    const form = document.createElement("form");
    const heading = document.createElement("h3");
    const previewButton = document.createElement("button");
    const section = document.createElement("div");

    heading.textContent = state.originalStream ? `Edit ${state.originalStream.name}` : "New stream";
    section.append(heading);

    previewButton.textContent = state.originalStream ? "Preview update" : "Preview create";
    previewButton.type = "submit";

    appendTextInput(form, "Name", state.streamForm.name, (value) => {
      state.streamForm.name = value;
      markPreviewStale();
    });
    appendTextInput(
      form,
      "Listen port",
      state.streamForm.listenPort,
      (value) => {
        state.streamForm.listenPort = value;
        markPreviewStale();
      },
      "number",
    );
    appendTextInput(form, "Upstream host", state.streamForm.upstreamHost, (value) => {
      state.streamForm.upstreamHost = value;
      markPreviewStale();
    });
    appendTextInput(
      form,
      "Upstream port",
      state.streamForm.upstreamPort,
      (value) => {
        state.streamForm.upstreamPort = value;
        markPreviewStale();
      },
      "number",
    );

    const streamManagedBy = state.originalStream?.managed_by;
    const showedStreamScopes = appendManagedByScopes(
      form,
      streamManagedBy,
      state.streamForm.managedByScope,
      state.streamForm.managedByUnitScopes,
      (value) => {
        state.streamForm.managedByScope = value;
        markPreviewStale();
      },
      (index, value) => {
        const next = state.streamForm.managedByUnitScopes.slice();
        next[index] = value;
        state.streamForm.managedByUnitScopes = next;
        markPreviewStale();
      },
    );
    if (streamManagedBy && showedStreamScopes) {
      const preserved = document.createElement("p");
      preserved.textContent =
        "Host, unit names, repo, and note stay as they are. Set each unit's scope before preview.";
      form.append(preserved);
    }

    const cancelButton = document.createElement("button");
    cancelButton.textContent = state.originalStream ? "Cancel edit" : "Reset form";
    cancelButton.type = "button";
    cancelButton.addEventListener("click", () => {
      resetStreamEditor();
      safeRender();
    });

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void previewCurrentStreamForm();
    });
    form.append(previewButton, document.createTextNode(" "), cancelButton);
    section.append(form);
    return section;
  }

  function renderServiceList(): HTMLElement {
    const heading = document.createElement("h3");
    const section = document.createElement("div");

    heading.textContent = "Services";
    section.append(heading);

    if (state.loading) {
      const loading = document.createElement("p");
      loading.textContent = "Loading services…";
      section.append(loading);
      return section;
    }

    if (state.services.length === 0) {
      const empty = document.createElement("p");
      empty.textContent = "No services found.";
      section.append(empty);
      return section;
    }

    const table = document.createElement("table");
    const headerRow = document.createElement("tr");

    styleTable(table);
    for (const title of ["Name", "Server name", "Kind", "Actions"]) {
      const cell = document.createElement("th");
      cell.textContent = title;
      styleTableCell(cell, true);
      headerRow.append(cell);
    }
    table.append(headerRow);

    for (const service of state.services) {
      const actionsCell = document.createElement("td");
      const deleteButton = document.createElement("button");
      const editButton = document.createElement("button");
      const kindCell = document.createElement("td");
      const nameCell = document.createElement("td");
      const row = document.createElement("tr");
      const serverCell = document.createElement("td");

      kindCell.textContent = service.kind;
      nameCell.textContent = service.name;
      serverCell.append(renderDomainLink(service.server_name, service.server_name));
      styleTableCell(actionsCell);
      styleTableCell(kindCell);
      styleTableCell(nameCell);
      styleTableCell(serverCell);

      editButton.textContent = "Edit";
      editButton.type = "button";
      editButton.addEventListener("click", () => {
        void beginEdit(service.name);
      });

      deleteButton.textContent = "Preview delete";
      deleteButton.type = "button";
      deleteButton.addEventListener("click", () => {
        void beginDelete(service.name);
      });

      actionsCell.append(editButton, document.createTextNode(" "), deleteButton);
      row.append(nameCell, serverCell, kindCell, actionsCell);
      table.append(row);
    }

    section.append(table);
    return section;
  }

  function renderStreamList(): HTMLElement {
    const heading = document.createElement("h3");
    const section = document.createElement("div");

    heading.textContent = "Streams";
    section.append(heading);

    if (state.loadingStreams) {
      const loading = document.createElement("p");
      loading.textContent = "Loading streams…";
      section.append(loading);
      return section;
    }

    if (state.streams.length === 0) {
      const empty = document.createElement("p");
      empty.textContent = "No streams found.";
      section.append(empty);
      return section;
    }

    const table = document.createElement("table");
    const headerRow = document.createElement("tr");

    styleTable(table);
    for (const title of ["Name", "Listen port", "Upstream", "Actions"]) {
      const cell = document.createElement("th");
      cell.textContent = title;
      styleTableCell(cell, true);
      headerRow.append(cell);
    }
    table.append(headerRow);

    for (const stream of state.streams) {
      const actionsCell = document.createElement("td");
      const deleteButton = document.createElement("button");
      const editButton = document.createElement("button");
      const listenPortCell = document.createElement("td");
      const nameCell = document.createElement("td");
      const row = document.createElement("tr");
      const upstreamCell = document.createElement("td");

      // Raw TCP passthrough has no HTTP endpoint to link to (unlike a
      // service's server_name), so the upstream is shown as plain text.
      listenPortCell.textContent = String(stream.listen_port);
      nameCell.textContent = stream.name;
      upstreamCell.textContent = `${stream.upstream.host}:${stream.upstream.port}`;
      styleTableCell(actionsCell);
      styleTableCell(listenPortCell);
      styleTableCell(nameCell);
      styleTableCell(upstreamCell);

      editButton.textContent = "Edit";
      editButton.type = "button";
      editButton.addEventListener("click", () => {
        void beginEditStream(stream.name);
      });

      deleteButton.textContent = "Preview delete";
      deleteButton.type = "button";
      deleteButton.addEventListener("click", () => {
        void beginDeleteStream(stream.name);
      });

      actionsCell.append(editButton, document.createTextNode(" "), deleteButton);
      row.append(nameCell, listenPortCell, upstreamCell, actionsCell);
      table.append(row);
    }

    section.append(table);
    return section;
  }

  function resetEditor(): void {
    state.form = blankFormState();
    state.originalService = null;
    invalidatePreview();
  }

  function resetStreamEditor(): void {
    state.streamForm = blankStreamFormState();
    state.originalStream = null;
    invalidatePreview();
  }

  function safeRender(): void {
    if (!disposed) {
      render();
    }
  }
}

function mountHealthDashboard(root: HTMLElement): () => void {
  const state: DashboardState = {
    certificates: null,
    certificatesError: null,
    data: null,
    error: null,
    lastUpdatedLabel: null,
    loading: true,
    refreshing: false,
  };
  let disposed = false;
  let intervalId: number | null = null;
  let requestVersion = 0;
  let requestInFlight = false;

  void refreshHealth("initial");
  intervalId = window.setInterval(() => {
    // Skip this poll tick rather than starting an overlapping request: /health/catalog
    // can legitimately take longer than healthPollIntervalMs (DNS checks retry with
    // backoff), and letting requests pile up means every response keeps getting
    // superseded before it lands, leaving the dashboard stuck on "Loading" forever.
    if (requestInFlight) {
      return;
    }
    void refreshHealth("poll");
  }, healthPollIntervalMs);
  render();

  return () => {
    disposed = true;
    if (intervalId !== null) {
      window.clearInterval(intervalId);
      intervalId = null;
    }
    root.replaceChildren();
  };

  async function refreshHealth(source: "initial" | "manual" | "poll"): Promise<void> {
    const currentRequest = requestVersion + 1;
    const hasData = state.data !== null;

    requestVersion = currentRequest;
    requestInFlight = true;
    state.error = null;
    state.loading = !hasData;
    state.refreshing = hasData;
    safeRender();

    // The catalog health and the certificate list are independent requests: each is shown the moment it settles, a
    // failure in one never blanks the other, and a slow catalog check never hides a finished certificate list. The
    // refresh is over (controls re-enabled, polling allowed again) only once both have settled, since a new request
    // meanwhile would supersede and discard the other one's response.
    let outstanding = 2;
    const settle = (): void => {
      outstanding -= 1;
      if (outstanding > 0) {
        return;
      }
      if (currentRequest === requestVersion) {
        requestInFlight = false;
      }
      if (disposed || currentRequest !== requestVersion) {
        return;
      }
      state.refreshing = false;
      safeRender();
    };

    void readManagedCertificates()
      .then(
        (certificates) => ({ certificates, error: null }),
        (error: unknown) => ({
          certificates: null,
          error:
            error instanceof DOMException && error.name === "TimeoutError"
              ? "Timed out loading certificates"
              : error instanceof Error
                ? error.message
                : "Failed to load certificates",
        }),
      )
      .then((result) => {
        if (!disposed && currentRequest === requestVersion) {
          if (result.certificates) {
            state.certificates = result.certificates;
          }
          state.certificatesError = result.error;
          safeRender();
        }
        settle();
      });

    try {
      const data = await readCatalogHealth();
      if (disposed || currentRequest !== requestVersion) {
        return;
      }
      state.data = data;
      state.error = null;
      state.lastUpdatedLabel = formatTimestamp(new Date());
    } catch (error: unknown) {
      if (disposed || currentRequest !== requestVersion) {
        return;
      }
      const message = error instanceof Error ? error.message : "Failed to load health data";
      state.error = hasData && source !== "initial" ? `Refresh failed: ${message}` : message;
    }

    // The catalog is on screen now; "Refresh now" stays disabled until the certificate list has settled too.
    state.loading = false;
    state.refreshing = true;
    safeRender();
    settle();
  }

  function render(): void {
    const container = document.createElement("div");
    const controls = document.createElement("div");
    const heading = document.createElement("h2");
    const refreshButton = document.createElement("button");

    heading.textContent = "Health dashboard";
    controls.append(heading);

    refreshButton.disabled = state.loading || state.refreshing;
    refreshButton.textContent = state.refreshing ? "Refreshing…" : "Refresh now";
    refreshButton.type = "button";
    refreshButton.addEventListener("click", () => {
      void refreshHealth("manual");
    });
    controls.append(refreshButton);

    const cadence = document.createElement("p");
    cadence.classList.add("message");
    cadence.textContent = state.lastUpdatedLabel
      ? `Auto-refreshes every 30s. Last updated ${state.lastUpdatedLabel}.`
      : "Auto-refreshes every 30s.";
    controls.append(cadence);

    if (state.error) {
      const errorNode = document.createElement("p");
      errorNode.classList.add("error-banner");
      errorNode.textContent = state.data ? `${state.error}. Showing last successful response.` : state.error;
      controls.append(errorNode);
    }

    if (state.loading && !state.data) {
      const loadingNode = document.createElement("p");
      loadingNode.textContent = "Loading health checks…";
      container.append(controls, loadingNode);
      // A certificate list that has already settled is not held back by the slow catalog checks.
      if (state.certificates !== null || state.certificatesError !== null) {
        container.append(renderCertificatePanel(state.certificates, state.certificatesError));
      }
      root.replaceChildren(container);
      return;
    }

    if (!state.data) {
      // The certificate inventory is its own request: it stays visible when the catalog check failed.
      const emptyNode = document.createElement("p");
      emptyNode.textContent = "Health data is not available yet.";
      container.append(controls, emptyNode, renderCertificatePanel(state.certificates, state.certificatesError));
      root.replaceChildren(container);
      return;
    }

    const coverage = renderCoverage(state.data);
    container.append(
      controls,
      renderHealthSummary(state.data, state.certificates, state.certificatesError),
      ...(coverage === null ? [] : [coverage]),
      renderServiceDashboard(state.data),
      renderCertificatePanel(state.certificates, state.certificatesError),
    );
    root.replaceChildren(container);
  }

  function renderCoverage(data: HealthResponse): HTMLElement | null {
    const checks = data.checks.filter((check) => check.dimension === "coverage" && check.status !== "skip");
    if (checks.length === 0) {
      return null;
    }
    const section = document.createElement("section");
    const heading = document.createElement("h3");
    heading.textContent = "Served but not in the catalog";
    section.append(heading);
    styleSection(section);

    const fails = checks.filter((check) => check.status === "fail");
    if (fails.length === 0) {
      const ok = document.createElement("p");
      ok.textContent = checks[0]?.detail ?? "Every name nginx serves is in the catalog.";
      section.append(ok);
      return section;
    }

    const list = document.createElement("ul");
    for (const check of fails) {
      const item = document.createElement("li");
      item.append(buildStatusBadge(check.status), document.createTextNode(` ${check.service}: ${check.detail}`));
      list.append(item);
    }
    section.append(list);
    return section;
  }

  function renderCertificatePanel(certificates: CertificatesResponse | null, error: null | string): HTMLElement {
    const section = document.createElement("section");
    const heading = document.createElement("h3");

    heading.textContent = "Certificates";
    section.append(heading);
    styleSection(section);

    if (error) {
      const errorNode = document.createElement("p");
      errorNode.classList.add("error-banner");
      errorNode.textContent = certificates ? `${error}. Showing last successful response.` : error;
      section.append(errorNode);
    }

    if (!certificates || certificates.certificates.length === 0) {
      const empty = document.createElement("p");
      empty.textContent = certificates ? "No managed certificates were found." : "Certificate data is not available yet.";
      section.append(empty, renderClientCertPlaceholder());
      return section;
    }

    if (!certificates.certbot_domains_configured) {
      const note = document.createElement("p");
      note.classList.add("message");
      note.textContent = "No certbot-domains file on this host, so renewal membership is not checked.";
      section.append(note);
    }

    const table = document.createElement("table");
    const headerRow = document.createElement("tr");

    styleTable(table);
    for (const title of ["Certificate", "Status", "Key", "Expires", "Days left", "Services", "Known to", "Detail"]) {
      const cell = document.createElement("th");
      cell.textContent = title;
      styleTableCell(cell, true);
      headerRow.append(cell);
    }
    table.append(headerRow);

    for (const certificate of certificates.certificates) {
      const row = document.createElement("tr");
      const cells = [
        document.createElement("td"),
        document.createElement("td"),
        document.createElement("td"),
        document.createElement("td"),
        document.createElement("td"),
        document.createElement("td"),
        document.createElement("td"),
        document.createElement("td"),
      ] as const;
      const [nameCell, statusCell, keyCell, expiresCell, daysCell, servicesCell, sourcesCell, detailCell] = cells;

      // A lineage name on disk need not be a hostname (the inventory lists whatever is there): only link one that is.
      nameCell.append(
        HOSTNAME_PATTERN.test(certificate.name)
          ? renderDomainLink(certificate.name, certificate.name)
          : document.createTextNode(certificate.name),
      );
      statusCell.append(buildStatusBadge(certificate.status));
      keyCell.textContent = certificate.key_type ?? "—";
      expiresCell.textContent = certificate.not_after ? formatTimestamp(certificate.not_after) : "—";
      daysCell.textContent = certificate.days_left === null ? "—" : String(certificate.days_left);
      servicesCell.textContent = certificate.services.join(", ") || "—";
      sourcesCell.textContent = certificate.sources.join(", ");
      detailCell.append(localizeTimestamps(certificate.detail));
      for (const finding of certificate.findings) {
        const note = document.createElement("p");
        note.classList.add("check-detail");
        note.textContent = finding;
        detailCell.append(note);
      }
      for (const cell of cells) {
        styleTableCell(cell);
      }

      row.append(...cells);
      table.append(row);
    }

    section.append(table, renderClientCertPlaceholder());
    return section;
  }

  function renderCheckCell(check: HealthCheck | null, applicable = true): HTMLElement {
    const wrapper = document.createElement("div");

    if (!check) {
      wrapper.textContent = applicable ? "No check returned." : "n/a";
      return wrapper;
    }

    const detail = document.createElement("p");
    detail.textContent = localizeTimestamps(check.detail);
    detail.classList.add("check-detail");

    wrapper.append(buildStatusBadge(check.status), detail);
    return wrapper;
  }

  function renderClientCertPlaceholder(): HTMLElement {
    const heading = document.createElement("h4");
    const note = document.createElement("p");
    const section = document.createElement("div");

    heading.textContent = "Client-cert / CRL status";
    note.textContent = "Coming soon — placeholder for #49's client-cert and CRL observability.";
    section.append(heading, note);
    return section;
  }

  function renderHealthSummary(
    data: HealthResponse,
    certificates: CertificatesResponse | null,
    certificatesError: null | string,
  ): HTMLElement {
    const groups = groupHealthChecks(data.checks);
    const failCount = data.checks.filter((check) => check.status === "fail").length;
    const healthyServices = groups.filter(
      (group) => !Object.values(group.checks).some((check) => check?.status === "fail"),
    ).length;
    const section = document.createElement("section");
    const heading = document.createElement("h3");
    const summary = document.createElement("p");
    const totals = document.createElement("p");

    // The certificate inventory is its own request: a failed certificate, or no answer at all, is not "healthy".
    const certificatesPending = certificates === null && certificatesError === null;
    const certificatesHealthy = certificates !== null && certificates.healthy && certificatesError === null;
    // "Healthy" is reserved for a healthy answer to both requests; while the inventory is still loading, say so.
    if (!data.healthy || (!certificatesPending && !certificatesHealthy)) {
      heading.textContent = "Overall status: attention needed";
    } else if (certificatesPending) {
      heading.textContent = "Overall status: checking certificates…";
    } else {
      heading.textContent = "Overall status: healthy";
    }
    const coverageFails = data.checks.filter((check) => check.dimension === "coverage" && check.status === "fail");
    const coverageNoun = coverageFails.length === 1 ? "name" : "names";
    const coverageVerb = coverageFails.length === 1 ? "is" : "are";
    const coverageNote =
      coverageFails.length > 0
        ? ` ${coverageFails.length} ${coverageNoun} nginx serves ${coverageVerb} not in the catalog.`
        : "";
    summary.textContent =
      groups.length > 0
        ? `${healthyServices}/${groups.length} services and streams have no failing checks.${coverageNote}`
        : `No services were returned by /health/catalog.${coverageNote}`;

    const okCount = data.checks.filter((check) => check.status === "ok").length;
    const skipCount = data.checks.filter((check) => check.status === "skip").length;
    totals.textContent = `${okCount} ok, ${failCount} fail, ${skipCount} skip across ${data.checks.length} checks.`;

    section.append(heading, summary, totals);
    if (certificatesPending) {
      const pendingNote = document.createElement("p");
      pendingNote.textContent = "Certificates are still loading.";
      section.append(pendingNote);
    } else if (!certificatesHealthy) {
      const certNote = document.createElement("p");
      const failing = certificates?.certificates.filter((certificate) => certificate.status === "fail").length ?? 0;
      certNote.textContent =
        certificates === null || certificatesError !== null
          ? `Certificates could not be listed: ${certificatesError ?? "no data yet"}.`
          : `${failing} managed certificate${failing === 1 ? "" : "s"} failing (see Certificates below).`;
      section.append(certNote);
    }
    styleSection(section);
    return section;
  }

  function renderServiceDashboard(data: HealthResponse): HTMLElement {
    const groups = groupHealthChecks(data.checks);
    const section = document.createElement("section");
    const heading = document.createElement("h3");

    heading.textContent = "Per-service checks";
    section.append(heading);
    styleSection(section);

    if (groups.length === 0) {
      const empty = document.createElement("p");
      empty.textContent = "No service checks were returned.";
      section.append(empty);
      return section;
    }

    const table = document.createElement("table");
    const headerRow = document.createElement("tr");

    styleTable(table);
    for (const title of ["Service", "Cert", "DNS", "Local DNS", "Upstream", "Client cert", "Runtime"]) {
      const cell = document.createElement("th");
      cell.textContent = title;
      styleTableCell(cell, true);
      headerRow.append(cell);
    }
    table.append(headerRow);

    for (const group of groups) {
      const certCell = document.createElement("td");
      const clientCertCell = document.createElement("td");
      const dnsCell = document.createElement("td");
      const localDnsCell = document.createElement("td");
      const row = document.createElement("tr");
      const runtimeCell = document.createElement("td");
      const serviceCell = document.createElement("td");
      const upstreamCell = document.createElement("td");

      certCell.append(renderCheckCell(group.checks.cert, !isStream(group.service)));
      clientCertCell.append(renderCheckCell(group.checks.client_cert, !isStream(group.service)));
      dnsCell.append(renderCheckCell(group.checks.dns, !isStream(group.service)));
      localDnsCell.append(renderCheckCell(group.checks.local_dns));
      runtimeCell.append(renderCheckCell(group.checks.runtime));
      serviceCell.textContent = group.service;
      upstreamCell.append(renderCheckCell(group.checks.upstream));
      styleTableCell(certCell);
      styleTableCell(clientCertCell);
      styleTableCell(dnsCell);
      styleTableCell(localDnsCell);
      styleTableCell(runtimeCell);
      styleTableCell(serviceCell);
      styleTableCell(upstreamCell);

      row.append(serviceCell, certCell, dnsCell, localDnsCell, upstreamCell, clientCertCell, runtimeCell);
      table.append(row);
    }

    section.append(table);
    return section;
  }

  function safeRender(): void {
    if (!disposed) {
      render();
    }
  }
}

function mountInfrastructureView(root: HTMLElement): () => void {
  const state: InfraViewState = {
    agreement: null,
    agreementError: null,
    agreementPending: true,
    data: null,
    error: null,
    loading: true,
    refreshing: false,
  };
  let disposed = false;
  let requestVersion = 0;

  void refresh("initial");
  render();

  return () => {
    disposed = true;
    root.replaceChildren();
  };

  async function refresh(source: "initial" | "manual"): Promise<void> {
    const currentRequest = requestVersion + 1;
    const hasData = state.data !== null;

    requestVersion = currentRequest;
    state.error = null;
    state.loading = !hasData;
    state.refreshing = hasData;
    safeRender();

    // The agreement checks only read files, so they come back at once and never wait on the probes; a failure of one
    // request does not hide the other.
    state.agreementPending = true;
    void readInfrastructureAgreement().then(
      (agreement) => {
        if (!disposed && currentRequest === requestVersion) {
          state.agreement = agreement;
          state.agreementError = null;
          state.agreementPending = false;
          safeRender();
        }
      },
      (error: unknown) => {
        if (!disposed && currentRequest === requestVersion) {
          state.agreementError = error instanceof Error ? error.message : "Failed to load the agreement checks";
          state.agreementPending = false;
          safeRender();
        }
      },
    );

    try {
      const data = await readInfrastructureHealth();
      if (disposed || currentRequest !== requestVersion) {
        return;
      }
      state.data = data;
      state.error = null;
    } catch (error: unknown) {
      if (disposed || currentRequest !== requestVersion) {
        return;
      }
      const message =
        error instanceof DOMException && error.name === "TimeoutError"
          ? "Timed out waiting for the infrastructure checks"
          : error instanceof Error
            ? error.message
            : "Failed to load the infrastructure checks";
      state.error = hasData && source !== "initial" ? `Refresh failed: ${message}` : message;
    }

    if (disposed || currentRequest !== requestVersion) {
      return;
    }
    state.loading = false;
    state.refreshing = false;
    safeRender();
  }

  function render(): void {
    const container = document.createElement("div");
    const controls = document.createElement("div");
    const heading = document.createElement("h2");
    const refreshButton = document.createElement("button");
    const note = document.createElement("p");

    heading.textContent = "Infrastructure services";
    controls.append(heading);

    refreshButton.disabled = state.loading || state.refreshing || state.agreementPending;
    refreshButton.textContent = state.loading || state.refreshing || state.agreementPending ? "Checking…" : "Check now";
    refreshButton.type = "button";
    refreshButton.addEventListener("click", () => {
      void refresh("manual");
    });
    controls.append(refreshButton);

    // No auto-poll: every load probes the live DNS, NTP and mail-relay hosts once each, and the scheduled
    // `home-warden-infra-health.timer` already does that every five minutes and mails on a change.
    note.classList.add("message");
    note.textContent =
      "The DNS, NTP and mail-relay addresses declared in the home repository, each probed once when this page loads or when you press Check now. A row shows SKIP when it is listed but not probed: DHCP services, and a DNS address when the zones declare no nameserver name to ask it for. Read-only.";
    controls.append(note);

    if (state.error) {
      const errorNode = document.createElement("p");
      errorNode.classList.add("error-banner");
      errorNode.textContent = state.data ? `${state.error}. Showing last successful response.` : state.error;
      controls.append(errorNode);
    }

    if (state.loading && !state.data) {
      const loadingNode = document.createElement("p");
      loadingNode.textContent = "Probing the infrastructure services…";
      container.append(controls, renderAgreementSection(), loadingNode);
      root.replaceChildren(container);
      return;
    }

    if (!state.data) {
      const emptyNode = document.createElement("p");
      emptyNode.textContent = "Infrastructure check data is not available yet.";
      container.append(controls, renderAgreementSection(), emptyNode);
      root.replaceChildren(container);
      return;
    }

    container.append(
      controls,
      renderAgreementSection(),
      renderInfraSummary(state.data),
      renderHostSection(state.data.checks),
      renderInfraTable(state.data.checks.filter((check) => check.role !== HOST_RESOURCES_ROLE)),
    );
    root.replaceChildren(container);
  }

  function renderAgreementSection(): HTMLElement {
    const section = document.createElement("div");
    const heading = document.createElement("h3");
    const headline = document.createElement("p");

    heading.textContent = "Agreement of the home repository";
    section.append(heading);
    if (state.agreementError) {
      headline.classList.add("error-banner");
      headline.textContent = state.agreementError;
      section.append(headline);
      return section;
    }
    if (!state.agreement) {
      headline.textContent = "Reading the agreement checks…";
      section.append(headline);
      return section;
    }
    headline.classList.add(state.agreement.healthy ? "message" : "error-banner");
    headline.textContent = state.agreement.healthy
      ? "The DNS and DHCP files in the home repository agree with each other."
      : "The DNS and DHCP files in the home repository do not agree with each other.";
    section.append(headline);

    const table = document.createElement("table");
    const headerRow = document.createElement("tr");

    styleTable(table);
    for (const title of ["Check", "Status", "Detail"]) {
      const cell = document.createElement("th");
      cell.textContent = title;
      styleTableCell(cell, true);
      headerRow.append(cell);
    }
    table.append(headerRow);
    for (const check of state.agreement.checks) {
      const row = document.createElement("tr");
      const nameCell = document.createElement("td");
      const statusCell = document.createElement("td");
      const detailCell = document.createElement("td");

      nameCell.textContent = check.check;
      statusCell.append(buildStatusBadge(check.status));
      detailCell.textContent = check.detail;
      for (const cell of [nameCell, statusCell, detailCell]) {
        styleTableCell(cell);
      }
      row.append(nameCell, statusCell, detailCell);
      table.append(row);
    }
    section.append(table);
    return section;
  }

  function renderInfraSummary(data: InfraResponse): HTMLElement {
    const section = document.createElement("div");
    const headline = document.createElement("p");

    const answered = data.checks.filter((check) => check.status === "ok").length;
    const notProbed = data.checks.filter((check) => check.status === "skip").length;
    const suffix = notProbed > 0 ? `; ${notProbed} listed but not probed` : "";

    headline.textContent = data.healthy
      ? `Every probed infrastructure address answered (${answered}${suffix}).`
      : "Something is wrong with the infrastructure services, or with how they are declared.";
    headline.classList.add(data.healthy ? "message" : "error-banner");
    section.append(headline);

    if (data.problems.length > 0) {
      const list = document.createElement("ul");

      for (const problem of data.problems) {
        const item = document.createElement("li");
        item.textContent = problem;
        list.append(item);
      }
      section.append(list);
    }
    return section;
  }

  // The machine home-warden runs on (#443): disk, inodes, CPU load and network volume, one row each.
  function renderHostSection(checks: InfraCheck[]): HTMLElement {
    const section = document.createElement("div");
    const rows = checks
      .filter((check) => check.role === HOST_RESOURCES_ROLE)
      .sort((left, right) => left.address.localeCompare(right.address));

    if (rows.length === 0) {
      return section;
    }

    const heading = document.createElement("h3");
    const headline = document.createElement("p");
    const failing = rows.filter((check) => check.status === "fail").length;
    const unmeasured = rows.filter((check) => check.status === "skip").length;
    const table = document.createElement("table");
    const headerRow = document.createElement("tr");
    const unmeasuredNote = unmeasured > 0 ? ` (${String(unmeasured)} still being assessed, see the rows below)` : "";

    heading.textContent = "This host";
    if (failing > 0) {
      headline.classList.add("error-banner");
      headline.textContent = `${failing} resource ${failing === 1 ? "check is" : "checks are"} over the limit on this host.`;
    } else if (unmeasured === rows.length) {
      headline.textContent = "Disk space, CPU load and network volume of this host have not been measured yet.";
    } else {
      headline.classList.add("message");
      headline.textContent =
        unmeasured > 0
          ? `No resource of this host is over its limit${unmeasuredNote}.`
          : "Disk space, CPU load and network volume of this host are within their limits.";
    }
    section.append(heading, headline);
    styleTable(table);
    for (const title of ["Resource", "Status", "Level", "Alarm repeats", "Detail"]) {
      const cell = document.createElement("th");
      cell.textContent = title;
      styleTableCell(cell, true);
      headerRow.append(cell);
    }
    table.append(headerRow);
    for (const check of rows) {
      const row = document.createElement("tr");
      const nameCell = document.createElement("td");
      const statusCell = document.createElement("td");
      const detailCell = document.createElement("td");

      const levelCell = document.createElement("td");
      const repeatCell = document.createElement("td");

      nameCell.textContent = check.address;
      statusCell.append(buildStatusBadge(check.status));
      levelCell.textContent = check.level ?? "";
      repeatCell.textContent = formatRepeat(check.resend_seconds, check.next_alarm_epoch);
      detailCell.textContent = check.detail;
      for (const cell of [nameCell, statusCell, levelCell, repeatCell, detailCell]) {
        styleTableCell(cell);
      }
      row.append(nameCell, statusCell, levelCell, repeatCell, detailCell);
      table.append(row);
    }
    section.append(table);
    return section;
  }

  function formatRepeat(seconds: number | undefined, nextEpoch: number | undefined): string {
    if (seconds === undefined || seconds <= 0) {
      return "";
    }
    const every =
      seconds % 3600 === 0 ? `every ${String(seconds / 3600)} h` : `every ${String(Math.round(seconds / 60))} min`;
    if (nextEpoch === undefined) {
      return `${every}; first mail at the next scheduled check`;
    }
    if (nextEpoch * MS_PER_SECOND <= Date.now()) {
      return `${every}; next due at the next scheduled check`;
    }
    return `${every}; next ${formatTimestamp(new Date(nextEpoch * MS_PER_SECOND))}`;
  }

  function renderInfraTable(checks: InfraCheck[]): HTMLElement {
    const rows = [...checks].sort(
      (left, right) => left.role.localeCompare(right.role) || left.address.localeCompare(right.address),
    );

    if (rows.length === 0) {
      const empty = document.createElement("p");
      empty.textContent = "No infrastructure checks were returned.";
      return empty;
    }

    const table = document.createElement("table");
    const headerRow = document.createElement("tr");

    styleTable(table);
    for (const title of ["Role", "Address", "Status", "Detail"]) {
      const cell = document.createElement("th");
      cell.textContent = title;
      styleTableCell(cell, true);
      headerRow.append(cell);
    }
    table.append(headerRow);

    for (const check of rows) {
      const row = document.createElement("tr");
      const roleCell = document.createElement("td");
      const addressCell = document.createElement("td");
      const statusCell = document.createElement("td");
      const detailCell = document.createElement("td");

      roleCell.textContent = check.role;
      addressCell.textContent = check.address;
      statusCell.append(buildStatusBadge(check.status));
      detailCell.textContent = check.detail;
      for (const cell of [roleCell, addressCell, statusCell, detailCell]) {
        styleTableCell(cell);
      }
      row.append(roleCell, addressCell, statusCell, detailCell);
      table.append(row);
    }

    return table;
  }

  function safeRender(): void {
    if (!disposed) {
      render();
    }
  }
}

function mountLoginForm(root: HTMLElement): void {
  root.classList.add("login-shell");
  let errorNode: HTMLParagraphElement | null = null;

  const heading = document.createElement("h1");
  heading.textContent = `${appLogo} home-warden login`;

  const form = document.createElement("form");
  const passwordInput = document.createElement("input");
  const passwordLabel = document.createElement("label");
  const submitButton = document.createElement("button");
  const usernameInput = document.createElement("input");
  const usernameLabel = document.createElement("label");

  form.autocomplete = "on";
  passwordInput.autocomplete = "current-password";
  passwordInput.name = "password";
  passwordInput.required = true;
  passwordInput.type = "password";
  passwordLabel.textContent = "Password";
  passwordLabel.htmlFor = "password";
  passwordInput.id = passwordLabel.htmlFor;
  submitButton.textContent = "Log in";
  submitButton.type = "submit";
  usernameInput.autocomplete = "username";
  usernameInput.id = "username";
  usernameInput.name = "username";
  usernameInput.required = true;
  usernameLabel.textContent = "Username";
  usernameLabel.htmlFor = usernameInput.id;

  form.append(
    usernameLabel,
    document.createElement("br"),
    usernameInput,
    document.createElement("br"),
    passwordLabel,
    document.createElement("br"),
    passwordInput,
    document.createElement("br"),
    submitButton,
  );

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    submitButton.disabled = true;
    clearLoginError();
    void login(usernameInput.value, passwordInput.value)
      .then(() => {
        window.location.assign(appPath);
      })
      .catch((error: unknown) => {
        const message = error instanceof Error ? error.message : "Login failed";
        errorNode = document.createElement("p");
        errorNode.classList.add("error-banner");
        errorNode.textContent = message;
        root.append(errorNode);
      })
      .finally(() => {
        submitButton.disabled = false;
      });
  });

  root.append(heading, form);

  function clearLoginError(): void {
    if (errorNode) {
      errorNode.remove();
      errorNode = null;
    }
  }
}

function mountDnsView(root: HTMLElement): () => void {
  const state: DnsViewState = {
    data: null,
    dynamic: null,
    dynamicError: null,
    dynamicLoading: true,
    error: null,
    loading: true,
    refreshing: false,
  };
  let disposed = false;
  let requestVersion = 0;

  void refresh("initial");
  render();

  return () => {
    disposed = true;
    root.replaceChildren();
  };

  async function refresh(source: "initial" | "manual"): Promise<void> {
    const currentRequest = requestVersion + 1;
    const hasData = state.data !== null;

    requestVersion = currentRequest;
    state.dynamicLoading = true;
    state.error = null;
    state.loading = !hasData;
    state.refreshing = hasData;
    safeRender();

    const recordsDone = (async () => {
      try {
        const data = await readDnsRecords();
        if (disposed || currentRequest !== requestVersion) {
          return;
        }
        state.data = data;
        state.error = null;
      } catch (error: unknown) {
        if (disposed || currentRequest !== requestVersion) {
          return;
        }
        const message = error instanceof Error ? error.message : "Failed to load DNS records";
        state.error = hasData && source !== "initial" ? `Refresh failed: ${message}` : message;
      } finally {
        if (disposed || currentRequest !== requestVersion) {
          return;
        }
        state.loading = false;
        state.refreshing = false;
        safeRender();
      }
    })();

    const dynamicDone = (async () => {
      try {
        const dynamic = await readDynamicDnsState();
        if (disposed || currentRequest !== requestVersion) {
          return;
        }
        state.dynamic = dynamic;
        state.dynamicError = null;
      } catch (error: unknown) {
        if (disposed || currentRequest !== requestVersion) {
          return;
        }
        state.dynamicError = error instanceof Error ? error.message : "Failed to load the dynamic DNS check";
      } finally {
        if (disposed || currentRequest !== requestVersion) {
          return;
        }
        state.dynamicLoading = false;
        safeRender();
      }
    })();

    await Promise.all([recordsDone, dynamicDone]);
  }

  function render(): void {
    const container = document.createElement("div");
    const controls = document.createElement("div");
    const heading = document.createElement("h2");
    const refreshButton = document.createElement("button");

    heading.textContent = "DNS records";
    controls.append(heading);

    refreshButton.disabled = state.loading || state.refreshing;
    refreshButton.textContent = state.refreshing ? "Refreshing…" : "Refresh now";
    refreshButton.type = "button";
    refreshButton.addEventListener("click", () => {
      void refresh("manual");
    });
    controls.append(refreshButton);

    const note = document.createElement("p");
    note.classList.add("message");
    note.textContent =
      "Local (the configuration repository's zones.yml, #108) and external (Cloudflare, #109) records actually registered for each service -- read-only.";
    controls.append(note);

    if (state.error) {
      const errorNode = document.createElement("p");
      errorNode.classList.add("error-banner");
      errorNode.textContent = state.data ? `${state.error}. Showing last successful response.` : state.error;
      controls.append(errorNode);
    }

    if (state.loading && !state.data) {
      const loadingNode = document.createElement("p");
      loadingNode.textContent = "Loading DNS records…";
      container.append(controls, renderDynamicDnsCheck(), loadingNode);
      root.replaceChildren(container);
      return;
    }

    if (!state.data) {
      const emptyNode = document.createElement("p");
      emptyNode.textContent = "DNS record data is not available yet.";
      container.append(controls, renderDynamicDnsCheck(), emptyNode);
      root.replaceChildren(container);
      return;
    }

    container.append(controls, renderDynamicDnsCheck(), renderDnsTable(state.data));
    root.replaceChildren(container);
  }

  function renderDynamicDnsCheck(): HTMLElement {
    const section = document.createElement("section");
    const title = document.createElement("h3");
    const summary = document.createElement("p");
    title.textContent = "Dynamic DNS";
    styleSection(section);
    section.append(title);
    if (state.dynamicError) {
      summary.classList.add("error-banner");
      summary.textContent = state.dynamicError;
      section.append(summary);
      return section;
    }
    if (state.dynamicLoading) {
      summary.textContent = "Loading the dynamic DNS check…";
      section.append(summary);
      return section;
    }
    const check = state.dynamic;
    if (!check) {
      summary.textContent = "No dynamic DNS check has run yet.";
      section.append(summary);
      return section;
    }
    summary.classList.add(check.ok ? "message" : "error-banner");
    const checkedAt = formatTimestamp(check.checked_at);
    const addressSummary = ` Public IPv4 of this LAN: ${check.ipv4 || "(unknown)"}.`;
    if (!check.enabled) {
      summary.textContent = `Dynamic DNS is off. Last looked at ${checkedAt}.${addressSummary}`;
    } else if (!check.ok) {
      summary.textContent = `Check failed at ${checkedAt}: ${check.error}${addressSummary}`;
    } else {
      summary.textContent = `Last check ${checkedAt}.${addressSummary}`;
    }
    section.append(summary);
    if (check.ipv6_note) {
      const note = document.createElement("p");
      note.classList.add("message");
      note.textContent = check.ipv6_note;
      section.append(note);
    }
    if (check.names.length > 0) {
      const table = document.createElement("table");
      const header = document.createElement("tr");
      styleTable(table);
      for (const label of ["Name", "A (public IPv4 of this LAN)", "AAAA (IPv6)", "Detail"]) {
        const cell = document.createElement("th");
        cell.textContent = label;
        styleTableCell(cell, true);
        header.append(cell);
      }
      table.append(header);
      for (const name of check.names) {
        const row = document.createElement("tr");
        const aaaa = name.ipv6
          ? `${name.ipv6} (${name.ipv6_source === "peer" ? "peer host" : "this host"}, ${aaaaOutcome(name.aaaa)})`
          : name.aaaa;
        const published = name.a === "updated" || name.a === "unchanged";
        const a = published && check.ipv4 ? `${check.ipv4} (${name.a})` : name.a;
        for (const value of [name.name, a, aaaa, name.detail]) {
          const cell = document.createElement("td");
          cell.textContent = value;
          styleTableCell(cell);
          row.append(cell);
        }
        table.append(row);
      }
      section.append(table);
    }
    return section;
  }

  function renderDnsTable(data: DnsRecordsResponse): HTMLElement {
    const services = [...data.services].sort((left, right) => (left.name ?? "").localeCompare(right.name ?? ""));

    if (services.length === 0) {
      const empty = document.createElement("p");
      empty.textContent = "No catalog services were returned.";
      return empty;
    }

    const table = document.createElement("table");
    const headerRow = document.createElement("tr");

    styleTable(table);
    for (const title of ["Service", "Local (upstream.host)", "External (server_name)"]) {
      const cell = document.createElement("th");
      cell.textContent = title;
      styleTableCell(cell, true);
      headerRow.append(cell);
    }
    table.append(headerRow);

    for (const service of services) {
      const row = document.createElement("tr");
      const serviceCell = document.createElement("td");

      serviceCell.textContent = service.name;
      styleTableCell(serviceCell);

      row.append(
        serviceCell,
        renderDnsRecordCell(service.local, service.upstream_host),
        renderDnsRecordCell(service.external, service.server_name),
      );
      table.append(row);
    }

    return table;
  }

  function renderDnsRecordCell(recordSet: DnsRecordSet, subject: null | string): HTMLTableCellElement {
    const cell = document.createElement("td");
    styleTableCell(cell);

    const label = document.createElement("div");
    label.classList.add("message");
    label.textContent = subject ?? "(none)";
    cell.append(label);

    if (recordSet.status === "not_applicable") {
      const span = document.createElement("span");
      span.classList.add("badge--skip");
      span.textContent = "N/A";
      cell.append(span);
      return cell;
    }

    if (recordSet.status === "not_configured") {
      const span = document.createElement("span");
      span.classList.add("badge--skip");
      span.textContent = "Not configured";
      cell.append(span);
      return cell;
    }

    if (recordSet.status === "error") {
      const span = document.createElement("span");
      span.classList.add("badge--fail");
      span.textContent = "Error";
      span.title = recordSet.detail ?? "";
      cell.append(span);
      return cell;
    }

    if (recordSet.status === "missing" || !recordSet.records || recordSet.records.length === 0) {
      const span = document.createElement("span");
      span.classList.add("badge--fail");
      span.textContent = "Missing";
      cell.append(span);
      return cell;
    }

    const list = document.createElement("ul");
    for (const record of recordSet.records) {
      const item = document.createElement("li");
      const ttlSuffix = record.ttl !== null ? ` (ttl ${record.ttl}s)` : "";
      const proxiedSuffix = record.proxied ? " (proxied)" : "";
      item.textContent = `${record.type} ${record.content ?? ""}${ttlSuffix}${proxiedSuffix}`;
      list.append(item);
    }
    cell.append(list);
    return cell;
  }

  function safeRender(): void {
    if (!disposed) {
      render();
    }
  }
}

function mountPage(root: HTMLElement): void {
  if (window.location.pathname === loginPath) {
    mountLoginForm(root);
    return;
  }
  mountAppShell(root);
}

function mountPkiView(root: HTMLElement): () => void {
  const state: PkiViewState = {
    data: null,
    error: null,
    loading: true,
    refreshing: false,
  };
  let disposed = false;
  let requestVersion = 0;

  void refresh("initial");
  render();

  return () => {
    disposed = true;
    root.replaceChildren();
  };

  async function refresh(source: "initial" | "manual"): Promise<void> {
    const currentRequest = requestVersion + 1;
    const hasData = state.data !== null;

    requestVersion = currentRequest;
    state.error = null;
    state.loading = !hasData;
    state.refreshing = hasData;
    safeRender();

    try {
      const data = await readPkiStatus();
      if (disposed || currentRequest !== requestVersion) {
        return;
      }
      state.data = data;
      state.error = null;
    } catch (error: unknown) {
      if (disposed || currentRequest !== requestVersion) {
        return;
      }
      const message = error instanceof Error ? error.message : "Failed to load client certificate status";
      state.error = hasData && source !== "initial" ? `Refresh failed: ${message}` : message;
    }

    if (disposed || currentRequest !== requestVersion) {
      return;
    }
    state.loading = false;
    state.refreshing = false;
    safeRender();
  }

  function render(): void {
    const container = document.createElement("div");
    const controls = document.createElement("div");
    const heading = document.createElement("h2");
    const refreshButton = document.createElement("button");

    heading.textContent = "Client certificates";
    controls.append(heading);

    refreshButton.disabled = state.loading || state.refreshing;
    refreshButton.textContent = state.refreshing ? "Refreshing…" : "Refresh now";
    refreshButton.type = "button";
    refreshButton.addEventListener("click", () => {
      void refresh("manual");
    });
    controls.append(refreshButton);

    const note = document.createElement("p");
    note.classList.add("message");
    note.textContent =
      "The private CA that gates vhosts with client_cert, read-only. Enroll, rotate and revoke devices with scripts/client-pki on the host.";
    controls.append(note);

    if (state.error) {
      const errorNode = document.createElement("p");
      errorNode.classList.add("error-banner");
      errorNode.textContent = state.data ? `${state.error}. Showing last successful response.` : state.error;
      controls.append(errorNode);
    }

    if (state.loading && !state.data) {
      const loadingNode = document.createElement("p");
      loadingNode.textContent = "Loading client certificate status…";
      container.append(controls, loadingNode);
      root.replaceChildren(container);
      return;
    }

    if (!state.data) {
      const emptyNode = document.createElement("p");
      emptyNode.textContent = "Client certificate status is not available yet.";
      container.append(controls, emptyNode);
      root.replaceChildren(container);
      return;
    }

    container.append(controls, ...renderPkiSections(state.data));
    root.replaceChildren(container);
  }

  function renderPkiSections(data: PkiStatusResponse): HTMLElement[] {
    const sections: HTMLElement[] = [];
    if (data.status === "not_configured") {
      const notice = document.createElement("p");
      notice.textContent = "No client CA on this host yet. Create one with ./scripts/client-pki init.";
      sections.push(notice);
    } else if (data.status === "error") {
      const errorNode = document.createElement("p");
      errorNode.classList.add("error-banner");
      errorNode.textContent = `Could not read the client CA store: ${data.detail ?? "unknown error"}`;
      sections.push(errorNode);
    } else {
      sections.push(renderAuthoritySection(data), renderCertificatesSection(data.certificates));
    }
    sections.push(renderVhostsSection(data.vhosts));
    return sections;
  }

  function renderAuthoritySection(data: PkiStatusResponse): HTMLElement {
    const section = document.createElement("section");
    const title = document.createElement("h3");
    const overall = document.createElement("p");
    const table = document.createElement("table");

    styleSection(section);
    title.textContent = "Certificate authority";
    overall.append("Overall: ", pkiStatusBadge(data.status));
    styleTable(table);
    table.append(
      pkiRow(
        "CA",
        data.ca?.cn ?? "(unknown)",
        data.ca?.status ?? "unknown",
        `expires ${formatTimestamp(data.ca?.expires)}`,
        data.ca?.days_remaining,
        data.ca?.reasons,
      ),
      pkiRow(
        "CRL",
        `last refreshed ${formatTimestamp(data.crl?.this_update)}`,
        data.crl?.status ?? "missing",
        `next update ${formatTimestamp(data.crl?.next_update)}`,
        data.crl?.days_remaining,
        data.crl?.reasons,
      ),
    );
    section.append(title, overall, table);
    return section;
  }

  function renderCertificatesSection(certificates: PkiCertificate[]): HTMLElement {
    const section = document.createElement("section");
    const title = document.createElement("h3");

    styleSection(section);
    title.textContent = `Issued certificates (${certificates.length})`;
    section.append(title);
    if (certificates.length === 0) {
      const empty = document.createElement("p");
      empty.textContent = "No certificates issued yet. Enroll a device with ./scripts/client-pki enroll.";
      section.append(empty);
      return section;
    }

    const table = document.createElement("table");
    styleTable(table);
    table.append(pkiHeaderRow(["Device (CN)", "Kind", "Status", "Expires", "Serial"]));
    for (const certificate of certificates) {
      const row = document.createElement("tr");
      const statusCell = document.createElement("td");
      const active = certificate.state === "active";
      const badge = active
        ? pkiStatusBadge(certificate.health)
        : pkiBadge(certificate.state ?? "unknown", "badge--skip");

      badge.title = [
        ...certificate.reasons.map(localizeTimestamps),
        certificate.revoked_at ? `revoked ${formatTimestamp(certificate.revoked_at)}` : "",
        certificate.superseded_by ? `superseded by ${certificate.superseded_by}` : "",
      ]
        .filter(Boolean)
        .join("; ");
      styleTableCell(statusCell);
      statusCell.append(badge);
      row.append(
        pkiCell(certificate.cn ?? "(unknown)"),
        pkiCell(certificate.kind ?? ""),
        statusCell,
        pkiCell(`${formatTimestamp(certificate.expires)}${formatPkiDays(active ? certificate.days_remaining : null)}`),
        pkiCell((certificate.serial ?? "").slice(0, 16)),
      );
      row.lastElementChild?.setAttribute("title", certificate.serial ?? "");
      table.append(row);
    }
    section.append(table);
    return section;
  }

  function renderVhostsSection(vhosts: PkiVhost[]): HTMLElement {
    const section = document.createElement("section");
    const title = document.createElement("h3");

    styleSection(section);
    title.textContent = "Vhosts using client certificates";
    section.append(title);
    if (vhosts.length === 0) {
      const empty = document.createElement("p");
      empty.textContent = "No catalog service sets client_cert.";
      section.append(empty);
      return section;
    }

    const table = document.createElement("table");
    styleTable(table);
    table.append(pkiHeaderRow(["Service", "server_name", "Mode", "Allowed CNs"]));
    for (const vhost of vhosts) {
      const row = document.createElement("tr");
      const allowed =
        vhost.allow_cn && vhost.allow_cn.length > 0 ? vhost.allow_cn.join(", ") : "any certificate from the CA";
      row.append(pkiCell(vhost.name), pkiCell(vhost.server_name ?? ""), pkiCell(vhost.mode ?? ""), pkiCell(allowed));
      table.append(row);
    }
    section.append(table);
    return section;
  }

  function safeRender(): void {
    if (!disposed) {
      render();
    }
  }
}

function formatPkiDays(days: null | number | undefined): string {
  return typeof days === "number" ? ` (${days} days)` : "";
}

// Every displayed timestamp is the browser's local time zone with UTC in parentheses, for example
// "2026-11-30 09:17:42 EST (2026-11-30T14:17:42Z)" (#290). Machine-readable values stay UTC ISO-8601.
// The server words every timestamp in a detail as `key=<its local zone> (<UTC ISO>)` (app/timefmt.py), e.g.
// `notAfter=... (2027-02-28T16:11:37Z)` or `nextUpdate=...`. Show each in the viewer's own zone, from the UTC
// value in the parentheses, so the dashboard agrees with every other timestamp on it.
function localizeTimestamps(detail: string): string {
  // One pass, so a timestamp this just printed is never matched again: `key=<local> (<UTC>)` becomes
  // `key=<local>`, and a bare UTC timestamp (tiny-pki's `revoked on 2026-...+00:00` reasons, from Python's
  // isoformat(), or `...Z`) becomes its local form.
  return detail.replace(
    /(?:(\w+)=\d{4}-\d{2}-\d{2} [^()]+ \((\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|\+00:00))\))|\b(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00))\b/g,
    (_match, key: string | undefined, paired: string | undefined, bare: string | undefined) =>
      key ? `${key}=${formatTimestamp(paired)}` : formatTimestamp(bare),
  );
}

function formatTimestamp(value: Date | null | string | undefined): string {
  if (value === null || value === undefined || value === "") {
    return "(unknown)";
  }
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    return String(value);
  }
  const parts = new Intl.DateTimeFormat("en-CA", {
    day: "2-digit",
    hour: "2-digit",
    hourCycle: "h23",
    minute: "2-digit",
    month: "2-digit",
    second: "2-digit",
    timeZoneName: "short",
    year: "numeric",
  }).formatToParts(date);
  const part = (type: Intl.DateTimeFormatPartTypes): string => parts.find((entry) => entry.type === type)?.value ?? "";
  const local = `${part("year")}-${part("month")}-${part("day")} ${part("hour")}:${part("minute")}:${part("second")}`;
  return `${local} ${part("timeZoneName")} (${date.toISOString().slice(0, 19)}Z)`;
}

// An address is published only for these outcomes; any other means it was tried or left alone, not confirmed.
function aaaaOutcome(status: string): string {
  return status === "updated" || status === "unchanged" ? status : `unconfirmed: ${status || "n/a"}`;
}

function mountDynamicDnsCard(isDisposed: () => boolean): HTMLElement {
  const card = document.createElement("section");
  const heading = document.createElement("h2");
  const lead = document.createElement("p");
  const status = document.createElement("p");
  const form = document.createElement("form");
  const enabledLabel = document.createElement("label");
  const enabledInput = document.createElement("input");
  const ipv6Label = document.createElement("label");
  const ipv6Input = document.createElement("input");
  const namesLabel = document.createElement("label");
  const namesInput = document.createElement("textarea");
  const saveButton = document.createElement("button");
  const previewLabel = document.createElement("label");
  const previewBox = document.createElement("textarea");
  const currentLabel = document.createElement("label");
  const currentBox = document.createElement("textarea");
  let request = 0;
  let records: DynamicDnsRecordOptions[] = [];
  let live: DynamicDnsStateOut | null = null;
  let liveUnavailable = false;

  styleSection(card);
  heading.textContent = "Dynamic DNS";
  lead.classList.add("message");
  lead.textContent =
    "Keep these public names pointed at this LAN's public IPv4 address (the one the internet sees, learned from the router or an outside lookup). With IPv6 on, a name also gets an AAAA: this host's own stable IPv6 address by default, or the stable address of another host on the LAN for a name set to follow it (such as the SSH gateway). Temporary IPv6 addresses are never published. The Cloudflare token is the one already in conf/cloudflare.ini.";
  enabledInput.type = "checkbox";
  ipv6Input.type = "checkbox";
  ipv6Input.checked = true;
  enabledLabel.append(enabledInput, " Enabled");
  ipv6Label.append(ipv6Input, " Publish IPv6");
  namesInput.rows = 4;
  namesLabel.append("Names, one per line", document.createElement("br"), namesInput);
  form.noValidate = true;
  saveButton.type = "submit";
  saveButton.textContent = "Save dynamic DNS";
  form.append(enabledLabel, document.createElement("br"), ipv6Label, document.createElement("br"), namesLabel);
  form.append(document.createElement("br"));
  const ttlInput = appendTextInput(form, "Record TTL (seconds)", "120", () => {}, "number");
  const routerInput = appendTextInput(form, "Router status URL (optional)", "", () => {});
  form.append(saveButton);
  for (const box of [previewBox, currentBox]) {
    box.readOnly = true;
    box.rows = 7;
    box.style.width = "100%";
    box.style.fontFamily = "monospace";
  }
  previewLabel.append("Will publish (read-only, follows the settings above)", document.createElement("br"), previewBox);
  currentLabel.append("Published at the last check (read-only)", document.createElement("br"), currentBox);
  for (const input of [enabledInput, ipv6Input, namesInput]) {
    input.addEventListener("input", renderPreview);
    input.addEventListener("change", renderPreview);
  }
  const fields = [enabledInput, ipv6Input, namesInput, ttlInput, routerInput];
  let ready = false;
  const setEditable = (on: boolean): void => {
    saveButton.disabled = !on;
    for (const field of fields) {
      field.disabled = !on;
    }
  };
  setEditable(false);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void save();
  });
  status.textContent = "Loading dynamic DNS settings…";
  card.append(heading, lead, status, currentLabel, previewLabel, form);
  void load();
  return card;

  function renderPreview(): void {
    const names = namesInput.value
      .split("\n")
      .map((name) => name.trim().toLowerCase().replace(/\.+$/u, ""))
      .filter((name) => name !== "");
    const ipv4 = live?.ipv4 || "(public IPv4 not known yet)";
    const lines: string[] = [];
    if (!enabledInput.checked) {
      lines.push("Dynamic DNS is off: nothing will be published.");
      previewBox.value = lines.join("\n");
      return;
    }
    lines.push(`Public IPv4 of this LAN: ${live?.ipv4 || "(not known yet; the first run learns it)"}`);
    for (const name of names) {
      const options = records.find((item) => item.name === name);
      const families = options?.families ?? "both";
      const parts: string[] = [];
      if (families !== "aaaa") {
        parts.push(`A ${ipv4}`);
      }
      if (families !== "a") {
        if (!ipv6Input.checked) {
          parts.push("AAAA none (IPv6 is off)");
        } else if (options?.ipv6_peer) {
          const port = options.ipv6_peer_port ? `, port ${String(options.ipv6_peer_port)} open` : "";
          // The last check's address may come from another source, so only the placeholder is shown here.
          parts.push(
            `AAAA the peer's stable address (host ${options.ipv6_peer}, only while it answers${port})`,
          );
        } else {
          parts.push(`AAAA ${live?.ipv6 || "this host's stable IPv6"} (this host)`);
        }
      }
      lines.push(`${name}: ${parts.join("; ")}`);
    }
    if (names.length === 0) {
      lines.push("No names listed.");
    }
    previewBox.value = lines.join("\n");
  }

  function renderCurrent(): void {
    if (!live) {
      currentBox.value = liveUnavailable ? "The last check could not be read." : "No check has run yet.";
      return;
    }
    const rows = live.names.map((item) => {
      const aaaa = item.ipv6
        ? `${item.ipv6} (${item.ipv6_source === "peer" ? "peer host" : "this host"}, ${aaaaOutcome(item.aaaa)})`
        : `no new address (${item.aaaa || "n/a"}; the record in DNS may still hold an older one)`;
      const published = item.a === "updated" || item.a === "unchanged";
      return `${item.name}: A ${published ? live?.ipv4 || "?" : `none (${item.a || "n/a"})`}; AAAA ${aaaa}${item.detail ? ` [${item.detail}]` : ""}`;
    });
    currentBox.value = [
      `Last check ${formatTimestamp(live.checked_at)}: ${live.ok ? "ok" : `failed (${live.error})`}`,
      `Public IPv4 of this LAN: ${live.ipv4 || "unknown"}`,
      ...rows,
    ].join("\n");
  }

  async function load(): Promise<void> {
    const current = ++request;
    try {
      const config = await readDynamicDnsConfig();
      live = await readDynamicDnsState().catch(() => {
        liveUnavailable = true;
        return null;
      });
      if (isDisposed() || current !== request) {
        return;
      }
      records = config.records;
      renderCurrent();
      enabledInput.checked = config.enabled;
      ipv6Input.checked = config.ipv6;
      namesInput.value = config.names.join("\n");
      ttlInput.value = String(config.ttl);
      routerInput.value = config.router_status_url;
      renderPreview();
      ready = true;
      setEditable(true);
      status.classList.remove("error-banner");
      status.textContent = config.enabled ? "Dynamic DNS is on." : "Dynamic DNS is off. Saving turns the timer's behavior on or off; the timer itself stays installed.";
    } catch (error: unknown) {
      if (isDisposed() || current !== request) {
        return;
      }
      ready = false;
      setEditable(false);
      status.classList.add("error-banner");
      status.textContent = error instanceof Error ? error.message : "Failed to load dynamic DNS settings";
    }
  }

  async function save(): Promise<void> {
    if (!ready) {
      return;
    }
    const current = ++request;
    setEditable(false);
    const ttl = Number(ttlInput.value);
    try {
      const saved = await fetchJson<DynamicDnsConfigOut>("/settings/dynamic-dns", {
        body: JSON.stringify({
          enabled: enabledInput.checked,
          ipv6: ipv6Input.checked,
          names: namesInput.value
            .split("\n")
            .map((name) => name.trim())
            .filter((name) => name !== ""),
          router_status_url: routerInput.value.trim(),
          ttl: Number.isInteger(ttl) ? ttl : 0,
        }),
        headers: { "Content-Type": "application/json" },
        method: "PUT",
        signal: AbortSignal.timeout(DYNAMIC_DNS_TIMEOUT_MS),
      });
      if (isDisposed() || current !== request) {
        return;
      }
      enabledInput.checked = saved.enabled;
      ipv6Input.checked = saved.ipv6;
      namesInput.value = saved.names.join("\n");
      ttlInput.value = String(saved.ttl);
      routerInput.value = saved.router_status_url;
      records = saved.records;
      renderPreview();
      status.classList.remove("error-banner");
      status.classList.add("message");
      status.textContent = "Saved. The next timer run uses these settings.";
    } catch (error: unknown) {
      if (isDisposed() || current !== request) {
        return;
      }
      status.classList.add("error-banner");
      status.textContent = error instanceof Error ? error.message : "Failed to save dynamic DNS settings";
    } finally {
      if (!isDisposed() && current === request) {
        setEditable(ready);
      }
    }
  }
}

function infraHealthAlertLead(environmentOverrides: boolean | null): string {
  const stopMailing =
    environmentOverrides === null
      ? "Leave the field blank to stop mailing when INFRA_HEALTH_ALERT_TO is not set. " +
        "While that variable is set, clearing this field does not stop email; remove the variable instead."
      : environmentOverrides
        ? "INFRA_HEALTH_ALERT_TO overrides this field, so clearing it does not stop email. " +
          "Remove that variable to change who is mailed."
        : "Leave the field blank to stop mailing.";
  return (
    "The scheduled infrastructure check emails this address when a probe fails, and again when it recovers. " +
    `Delivery uses the SMTP settings above. ${stopMailing} The check still reports the failure.`
  );
}

function mountInfraHealthAlertCard(isDisposed: () => boolean): HTMLElement {
  const card = document.createElement("section");
  const heading = document.createElement("h2");
  const lead = document.createElement("p");
  const status = document.createElement("p");
  const form = document.createElement("form");
  const saveButton = document.createElement("button");
  let request = 0;
  let ready = false;

  styleSection(card);
  heading.textContent = "Infrastructure alerts";
  lead.classList.add("message");
  lead.textContent = infraHealthAlertLead(null);
  form.noValidate = true;
  saveButton.type = "submit";
  saveButton.textContent = "Save alert recipient";
  const recipientInput = appendTextInput(form, "Alert recipient", "", () => {}, "email");
  form.append(saveButton);
  const setEditable = (on: boolean): void => {
    saveButton.disabled = !on;
    recipientInput.disabled = !on;
  };
  setEditable(false);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void save();
  });
  status.textContent = "Loading infrastructure alert recipient…";
  card.append(heading, lead, status, form);
  void load();
  return card;

  function show(settings: InfraHealthSettingsOut, message: string): void {
    recipientInput.value = settings.alert_to;
    lead.textContent = infraHealthAlertLead(settings.environment_overrides);
    status.classList.remove("error-banner");
    status.classList.add("message");
    if (settings.environment_overrides) {
      status.textContent =
        `${message} INFRA_HEALTH_ALERT_TO is set, so the scheduled check currently mails ` +
        `${settings.effective_alert_to || "nobody"}.`;
      return;
    }
    if (settings.effective_alert_to === "") {
      status.textContent = `${message} No recipient is configured, so a failed check is logged and not mailed.`;
      return;
    }
    status.textContent = message;
  }

  async function load(): Promise<void> {
    const current = ++request;
    try {
      const settings = await fetchJson<InfraHealthSettingsOut>("/settings/infra-health", {
        method: "GET",
        signal: AbortSignal.timeout(INFRA_HEALTH_SETTINGS_TIMEOUT_MS),
      });
      if (isDisposed() || current !== request) {
        return;
      }
      ready = true;
      show(settings, "Saved recipient loaded.");
      setEditable(true);
    } catch (error: unknown) {
      if (isDisposed() || current !== request) {
        return;
      }
      status.classList.add("error-banner");
      status.textContent = error instanceof Error ? error.message : "Failed to load the infrastructure alert recipient";
    }
  }

  async function save(): Promise<void> {
    if (!ready) {
      return;
    }
    const current = ++request;
    setEditable(false);
    try {
      const saved = await fetchJson<InfraHealthSettingsOut>("/settings/infra-health", {
        body: JSON.stringify({ alert_to: recipientInput.value.trim() }),
        headers: { "Content-Type": "application/json" },
        method: "PUT",
        signal: AbortSignal.timeout(INFRA_HEALTH_SETTINGS_TIMEOUT_MS),
      });
      if (isDisposed() || current !== request) {
        return;
      }
      show(saved, "Saved. The next scheduled check uses this recipient.");
    } catch (error: unknown) {
      if (isDisposed() || current !== request) {
        return;
      }
      status.classList.add("error-banner");
      status.textContent = error instanceof Error ? error.message : "Failed to save the infrastructure alert recipient";
    } finally {
      if (!isDisposed() && current === request) {
        setEditable(ready);
      }
    }
  }
}

function hostHealthLead(environmentOverrides: boolean): string {
  const overrides = environmentOverrides
    ? " A HOST_* variable of the web service overrides some of what is saved here, so the values in force may differ."
    : "";
  return (
    "A resource over its warning limit is mailed once, and again at the interval of its level (daily at a warning, " +
    "twice a day when high, hourly when critical). A rise to a higher level is mailed at once. " +
    "With no address below, the alarms go to the infrastructure alert recipient." +
    overrides
  );
}

function mountHostHealthCard(isDisposed: () => boolean): HTMLElement {
  const card = document.createElement("section");
  const heading = document.createElement("h2");
  const lead = document.createElement("p");
  const status = document.createElement("p");
  const form = document.createElement("form");
  const saveButton = document.createElement("button");
  const inputs = new Map<string, { input: HTMLInputElement; scale: number }>();
  let request = 0;
  let ready = false;

  styleSection(card);
  heading.textContent = "Host resource alarms";
  lead.classList.add("message");
  lead.textContent = hostHealthLead(false);
  form.noValidate = true;
  saveButton.type = "submit";
  saveButton.textContent = "Save host resource alarms";
  const recipientInput = appendTextInput(form, "Alarm recipient (empty: the infrastructure recipient)", "", () => {}, "email");
  for (const { group, label, scale } of HOST_HEALTH_GROUPS) {
    for (const level of HOST_HEALTH_LEVELS) {
      const input = appendTextInput(form, `${label}, ${level}`, "", () => {}, "number");
      input.step = "any";
      inputs.set(`${group}_${level}`, { input, scale });
    }
  }
  const passes = appendTextInput(form, "Scheduled passes a network rate must hold", "", () => {}, "number");
  form.append(saveButton);
  const setEditable = (on: boolean): void => {
    saveButton.disabled = !on;
    recipientInput.disabled = !on;
    passes.disabled = !on;
    for (const { input } of inputs.values()) {
      input.disabled = !on;
    }
  };
  setEditable(false);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void save();
  });
  status.textContent = "Loading host resource alarm settings…";
  card.append(heading, lead, status, form);
  void load();
  return card;

  function show(settings: HostHealthSettingsOut, message: string): void {
    recipientInput.value = settings.alert_to;
    passes.value = String(settings.network_passes);
    for (const [key, { input, scale }] of inputs) {
      const value = settings[key];
      input.value = typeof value === "number" ? String(value / scale) : "";
    }
    lead.textContent = hostHealthLead(settings.environment_overrides);
    status.classList.remove("error-banner");
    status.classList.add("message");
    if (typeof settings.problem === "string" && settings.problem !== "") {
      status.classList.remove("message");
      status.classList.add("error-banner");
      status.textContent = `${message} These settings are not in force: ${settings.problem}`;
      return;
    }
    status.textContent =
      settings.effective_alert_to === ""
        ? `${message} No recipient is configured, so an alarm is logged and not mailed.`
        : `${message} Alarms are mailed to ${settings.effective_alert_to}.`;
  }

  async function load(): Promise<void> {
    const current = ++request;
    try {
      const settings = await fetchJson<HostHealthSettingsOut>("/settings/host-health", {
        method: "GET",
        signal: AbortSignal.timeout(HOST_HEALTH_SETTINGS_TIMEOUT_MS),
      });
      if (isDisposed() || current !== request) {
        return;
      }
      ready = true;
      show(settings, "Saved settings loaded.");
      setEditable(true);
    } catch (error: unknown) {
      if (isDisposed() || current !== request) {
        return;
      }
      status.classList.add("error-banner");
      status.textContent = error instanceof Error ? error.message : "Failed to load the host resource alarm settings";
    }
  }

  async function save(): Promise<void> {
    if (!ready) {
      return;
    }
    const current = ++request;
    const body: Record<string, number | string> = {
      alert_to: recipientInput.value.trim(),
      network_passes: Number(passes.value),
    };
    for (const [key, { input, scale }] of inputs) {
      body[key] = Number(input.value) * scale;
    }
    setEditable(false);
    try {
      const saved = await fetchJson<HostHealthSettingsOut>("/settings/host-health", {
        body: JSON.stringify(body),
        headers: { "Content-Type": "application/json" },
        method: "PUT",
        signal: AbortSignal.timeout(HOST_HEALTH_SETTINGS_TIMEOUT_MS),
      });
      if (isDisposed() || current !== request) {
        return;
      }
      show(saved, "Saved. The next scheduled check uses these limits.");
    } catch (error: unknown) {
      if (isDisposed() || current !== request) {
        return;
      }
      status.classList.add("error-banner");
      status.textContent = error instanceof Error ? error.message : "Failed to save the host resource alarm settings";
    } finally {
      if (!isDisposed() && current === request) {
        setEditable(ready);
      }
    }
  }
}

function mountSettingsPanel(root: HTMLElement): () => void {
  // Inputs are built ONCE and never torn down/rebuilt on a keystroke --
  // only their .value is ever set imperatively (on initial load, on save,
  // on delete). Regression: an earlier version called a full render() from
  // every field's `input` handler, which replaced the whole card
  // (including the element the operator was actively typing into) after
  // every character.
  const state: SmtpSettingsState = {
    deleting: false,
    error: null,
    existing: null,
    existingUnknown: false,
    loading: true,
    message: null,
    saving: false,
    suggestion: null,
    suggestionReason: null,
    testPassed: false,
    testing: false,
  };
  let disposed = false;

  const card = document.createElement("div");
  const heading = document.createElement("h2");
  const lead = document.createElement("p");
  const currentHost = document.createElement("p");
  const statusHost = document.createElement("div");
  const form = document.createElement("form");
  const testHeading = document.createElement("h3");
  const testForm = document.createElement("form");

  heading.textContent = "SMTP settings";
  lead.classList.add("message");
  lead.textContent =
    "Outgoing email for catalog-health, dynamic DNS, and infrastructure alerts. Fill in the fields, send a successful test email, then save (the Save button is at the bottom of this card).";
  form.noValidate = true;
  testForm.noValidate = true;
  testHeading.textContent = "Send test email";

  // Bumped on every change to the draft (typed or applied), so a test result for an older draft cannot approve a newer one.
  let draftGeneration = 0;
  let editedSinceSuggestionRequest = false;
  let suggestionApplied = false;
  let suggestionPending = false;
  // Only the latest probe may land: an older one that finishes late is ignored.
  let suggestionRequest = 0;
  const hostInput = appendTextInput(form, "SMTP host", "", markDirty);
  const portInput = appendTextInput(form, "Port", "25", markDirty, "number");
  const usernameInput = appendTextInput(form, "Username (optional)", "", markDirty);
  const passwordInput = appendTextInput(form, "Password (optional)", "", markDirty, "password");
  passwordInput.autocomplete = "new-password";
  const mailDomainInput = appendTextInput(form, "Mail domain", "", markDirty);
  const fromAddressInput = appendTextInput(form, "From address", "", markDirty);
  const fromDisplayNameInput = appendTextInput(form, "From display name", "", markDirty);
  fromDisplayNameInput.placeholder = "Home Warden (<host>) when blank";

  const actions = document.createElement("div");
  const saveHint = document.createElement("p");
  const saveButton = document.createElement("button");
  const deleteButton = document.createElement("button");
  saveButton.type = "button";
  saveButton.addEventListener("click", saveSettings);
  deleteButton.type = "button";
  deleteButton.addEventListener("click", deleteSettings);
  actions.append(saveButton, deleteButton);
  saveHint.classList.add("message");
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    saveSettings();
  });

  const recipientInput = appendTextInput(testForm, "Recipient", "", () => {}, "email");
  const testButton = document.createElement("button");
  testButton.type = "button";
  testButton.addEventListener("click", sendTestEmail);
  testForm.append(testButton);
  testForm.addEventListener("submit", (event) => {
    event.preventDefault();
    sendTestEmail();
  });

  styleSection(card);
  currentHost.classList.add("message");
  card.append(heading, lead, currentHost, statusHost, form, testHeading, testForm, saveHint, actions);
  root.replaceChildren(
    card,
    mountInfraHealthAlertCard(() => disposed),
    mountHostHealthCard(() => disposed),
    mountDynamicDnsCard(() => disposed),
  );

  updateButtons();
  updateStatus();
  void refreshSettings();

  return () => {
    disposed = true;
    root.replaceChildren();
  };

  function applyConfigToInputs(config: null | SmtpConfigOut): void {
    draftGeneration += 1;
    hostInput.value = config?.host ?? "";
    portInput.value = String(config?.port ?? 25);
    usernameInput.value = config?.username ?? "";
    passwordInput.value = "";
    passwordInput.placeholder = config?.password_configured
      ? "leave blank to keep current"
      : "leave blank if not required";
    mailDomainInput.value = config?.mail_domain ?? "";
    fromAddressInput.value = config?.from_address ?? "";
    fromDisplayNameInput.value = config?.from_display_name ?? "";
  }

  function buildDraft(): SmtpConfigIn {
    const password = passwordInput.value;
    return {
      from_address: fromAddressInput.value.trim(),
      from_display_name: fromDisplayNameInput.value.trim(),
      host: hostInput.value.trim(),
      mail_domain: mailDomainInput.value.trim(),
      password: password === "" ? null : password,
      port: Number(portInput.value) || 25,
      username: usernameInput.value.trim(),
    };
  }

  function deleteSettings(): void {
    if (state.deleting || disposed) {
      return;
    }
    state.deleting = true;
    state.error = null;
    state.message = "Deleting SMTP settings…";
    updateButtons();
    updateStatus();
    deleteSmtpSettings()
      .then(() => {
        if (disposed) {
          return;
        }
        state.existing = null;
        state.existingUnknown = false;
        applyConfigToInputs(null);
        state.testPassed = false;
        state.message = "Deleted SMTP settings.";
        // Not awaited: the probe can take seconds, and the form must stay usable meanwhile.
        void loadSuggestion();
      })
      .catch((error: unknown) => {
        if (disposed) {
          return;
        }
        state.error = error instanceof Error ? error.message : "Failed to delete SMTP settings";
      })
      .finally(() => {
        if (disposed) {
          return;
        }
        state.deleting = false;
        updateButtons();
        updateStatus();
      });
  }

  async function loadSuggestion(): Promise<void> {
    // Only when nothing is saved: what is saved is what is in effect. A failed probe is not an error for the
    // operator, who can still type the relay in by hand.
    state.suggestion = null;
    state.suggestionReason = null;
    // The probe can take a few seconds: whatever the operator types meanwhile is not overwritten when it lands.
    editedSinceSuggestionRequest = false;
    suggestionApplied = false;
    suggestionPending = true;
    suggestionRequest += 1;
    const request = suggestionRequest;
    updateStatus();
    try {
      const result = await readSmtpSuggestion();
      if (disposed || request !== suggestionRequest) {
        return;
      }
      state.suggestion = result.suggestion;
      state.suggestionReason = result.reason;
      if (result.suggestion && !editedSinceSuggestionRequest) {
        suggestionApplied = true;
        draftGeneration += 1;
        hostInput.value = result.suggestion.host;
        portInput.value = String(result.suggestion.port);
        mailDomainInput.value = result.suggestion.mail_domain;
        fromAddressInput.value = result.suggestion.from_address;
        state.testPassed = false;
      }
    } catch {
      if (disposed || request !== suggestionRequest) {
        return;
      }
      state.suggestionReason = "Could not look for an SMTP server on this domain.";
    }
    suggestionPending = false;
    updateButtons();
    updateStatus();
  }

  function markDirty(): void {
    editedSinceSuggestionRequest = true;
    draftGeneration += 1;
    state.testPassed = false;
    updateButtons();
  }

  async function refreshSettings(): Promise<void> {
    try {
      const existing = await readSmtpSettings();
      if (disposed) {
        return;
      }
      state.existing = existing;
      state.existingUnknown = false;
      applyConfigToInputs(existing);
      state.testPassed = existing !== null;
      if (existing === null) {
        // Not awaited, so a slow or stalled probe cannot hold the form disabled.
        void loadSuggestion();
      }
    } catch (error: unknown) {
      if (disposed) {
        return;
      }
      state.existingUnknown = true;
      state.error = error instanceof Error ? error.message : "Failed to load SMTP settings";
    } finally {
      if (!disposed) {
        state.loading = false;
        updateButtons();
        updateStatus();
      }
    }
  }

  function saveSettings(): void {
    if (!state.testPassed || state.saving || disposed) {
      return;
    }
    state.saving = true;
    state.error = null;
    state.message = "Saving SMTP settings…";
    updateButtons();
    updateStatus();
    saveSmtpSettings(buildDraft())
      .then((saved) => {
        if (disposed) {
          return;
        }
        state.existing = saved;
        state.existingUnknown = false;
        applyConfigToInputs(saved);
        state.message = `Saved SMTP settings for ${saved.host}:${saved.port}.`;
      })
      .catch((error: unknown) => {
        if (disposed) {
          return;
        }
        state.error = error instanceof Error ? error.message : "Failed to save SMTP settings";
      })
      .finally(() => {
        if (disposed) {
          return;
        }
        state.saving = false;
        updateButtons();
        updateStatus();
      });
  }

  function sendTestEmail(): void {
    if (state.testing || disposed) {
      return;
    }
    if (hostInput.value.trim() === "") {
      state.error = "Expected SMTP host, got empty value";
      updateStatus();
      return;
    }
    if (mailDomainInput.value.trim() === "") {
      state.error = "Expected mail domain, got empty value";
      updateStatus();
      return;
    }
    if (recipientInput.value.trim() === "") {
      state.error = "Expected recipient email, got empty value";
      updateStatus();
      return;
    }
    state.testing = true;
    state.error = null;
    state.message = "Sending test email…";
    updateButtons();
    updateStatus();
    const testedGeneration = draftGeneration;
    sendSmtpTestEmail({ ...buildDraft(), to_address: recipientInput.value.trim() })
      .then((result) => {
        if (disposed) {
          return;
        }
        if (result.ok && testedGeneration !== draftGeneration) {
          state.message = "The settings changed while the test email was sending; send another test.";
        } else if (result.ok) {
          state.testPassed = true;
          state.message = result.message;
        } else {
          state.error = result.message;
          state.message = null;
        }
      })
      .catch((error: unknown) => {
        if (disposed) {
          return;
        }
        state.error = error instanceof Error ? error.message : "Failed to send test email";
      })
      .finally(() => {
        if (disposed) {
          return;
        }
        state.testing = false;
        updateButtons();
        updateStatus();
      });
  }

  function updateCurrent(): void {
    if (state.loading) {
      currentHost.textContent = "";
      return;
    }
    if (state.existingUnknown) {
      currentHost.textContent = "The saved SMTP settings could not be read, so whether any are saved is unknown.";
      return;
    }
    if (state.existing) {
      const { from_address: from, from_display_name: displayName, host, port, send_ready: ready, username } =
        state.existing;
      const login = username ? ` as ${username}` : " with no username";
      const shownName = displayName === "" ? "the default Home Warden name for this host" : displayName;
      currentHost.textContent =
        `Current setting: ${host}:${port}${login}, sending from ${shownName} <${from}>. ` +
        (ready
          ? "The settings are complete; the relay itself is not checked until mail is sent."
          : "Not enough to send mail yet: it needs a host, a from address and a mail domain, and a username and password that are either both set or both empty.");
      return;
    }
    const notEmailed = "No SMTP settings are saved, so alerts are not emailed (they go to stderr). ";
    if (state.suggestion) {
      const { banner, host, port } = state.suggestion;
      currentHost.textContent =
        `${notEmailed}Found ${host}:${port} ("${banner}") ` +
        (suggestionApplied
          ? "and filled it in below. It is not saved: send a successful test email, then Save."
          : "but left the form alone because you had started typing.");
      return;
    }
    currentHost.textContent = suggestionPending
      ? `${notEmailed}Looking for an SMTP server on this domain…`
      : `${notEmailed}${state.suggestionReason ?? ""}`.trim();
  }

  function updateButtons(): void {
    saveButton.disabled = !state.testPassed || state.saving || state.loading;
    saveButton.title = state.testPassed ? "" : "Send a successful test email first";
    saveHint.textContent = state.testPassed
      ? "Save is available for these settings."
      : "Save is off until a test email succeeds: fill in the host above, enter a recipient, and send the test email.";
    saveButton.textContent = state.saving ? "Saving…" : "Save SMTP settings";

    deleteButton.disabled = state.existing === null || state.deleting || state.loading;
    deleteButton.textContent = state.deleting ? "Deleting…" : "Delete SMTP settings";

    testButton.disabled = state.testing || state.loading;
    testButton.textContent = state.testing ? "Sending…" : "Send test email";
  }

  function updateStatus(): void {
    updateCurrent();
    const children: HTMLElement[] = [];
    if (state.loading) {
      const loadingNode = document.createElement("p");
      loadingNode.classList.add("message");
      loadingNode.textContent = "Loading…";
      children.push(loadingNode);
    }
    if (state.message) {
      const messageNode = document.createElement("p");
      messageNode.classList.add("message");
      messageNode.textContent = state.message;
      children.push(messageNode);
    }
    if (state.error) {
      const errorNode = document.createElement("p");
      errorNode.classList.add("error-banner");
      errorNode.textContent = state.error;
      children.push(errorNode);
    }
    statusHost.replaceChildren(...children);
  }
}

function parseListField(value: string): string[] {
  return value
    .split(/[\n,]/u)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

async function previewCatalogMutation(request: CatalogMutationRequest): Promise<PreviewResponse> {
  return fetchJson<PreviewResponse>("/catalog/preview", {
    body: JSON.stringify(request),
    headers: { "Content-Type": "application/json" },
    method: "POST",
  });
}

async function readManagedCertificates(): Promise<CertificatesResponse> {
  return fetchJson<CertificatesResponse>("/health/certificates", {
    method: "GET",
    signal: AbortSignal.timeout(CERTIFICATES_TIMEOUT_MS),
  });
}

async function readCatalogHealth(): Promise<HealthResponse> {
  return fetchJson<HealthResponse>("/health/catalog", {
    method: "GET",
  });
}

async function readInfrastructureHealth(): Promise<InfraResponse> {
  return fetchJson<InfraResponse>("/health/infrastructure", {
    method: "GET",
    signal: AbortSignal.timeout(INFRASTRUCTURE_TIMEOUT_MS),
  });
}

async function readInfrastructureAgreement(): Promise<AgreementResponse> {
  return fetchJson<AgreementResponse>("/health/infrastructure/agreement", {
    method: "GET",
    signal: AbortSignal.timeout(INFRASTRUCTURE_TIMEOUT_MS),
  });
}

async function readDynamicDnsConfig(): Promise<DynamicDnsConfigOut> {
  return fetchJson<DynamicDnsConfigOut>("/settings/dynamic-dns", {
    method: "GET",
    signal: AbortSignal.timeout(DYNAMIC_DNS_TIMEOUT_MS),
  });
}

async function readDynamicDnsState(): Promise<DynamicDnsStateOut | null> {
  return fetchJson<DynamicDnsStateOut | null>("/settings/dynamic-dns/state", {
    method: "GET",
    signal: AbortSignal.timeout(DYNAMIC_DNS_TIMEOUT_MS),
  });
}

async function readDnsRecords(): Promise<DnsRecordsResponse> {
  return fetchJson<DnsRecordsResponse>("/dns/records", {
    method: "GET",
  });
}

async function readPkiStatus(): Promise<PkiStatusResponse> {
  return fetchJson<PkiStatusResponse>("/pki/status", {
    method: "GET",
  });
}

async function readCatalogService(name: string): Promise<ServiceEntry> {
  const response = await fetchJson<{ service: ServiceEntry }>(`/catalog/services/${encodeURIComponent(name)}`, {
    method: "GET",
  });
  return response.service;
}

async function readCatalogServices(): Promise<ServiceEntry[]> {
  const response = await fetchJson<{ services: ServiceEntry[] }>("/catalog/services", {
    method: "GET",
  });
  return response.services;
}

async function readCatalogStream(name: string): Promise<StreamEntry> {
  const response = await fetchJson<{ stream: StreamEntry }>(`/catalog/streams/${encodeURIComponent(name)}`, {
    method: "GET",
  });
  return response.stream;
}

async function readCatalogStreams(): Promise<StreamEntry[]> {
  const response = await fetchJson<{ streams: StreamEntry[] }>("/catalog/streams", {
    method: "GET",
  });
  return response.streams;
}

async function readSession(): Promise<SessionResponse | null> {
  const response = await fetch("/auth/session", {
    credentials: "same-origin",
    method: "GET",
  });
  if (response.status === 401) {
    return null;
  }
  if (!response.ok) {
    throw new Error(await errorMessage(response));
  }
  return (await response.json()) as SessionResponse;
}

async function readSmtpSettings(): Promise<null | SmtpConfigOut> {
  return fetchJson<null | SmtpConfigOut>("/settings/smtp", { method: "GET" });
}

async function readSmtpSuggestion(): Promise<SmtpSuggestionResponse> {
  return fetchJson<SmtpSuggestionResponse>("/settings/smtp/suggestion", {
    method: "GET",
    signal: AbortSignal.timeout(SMTP_SUGGESTION_TIMEOUT_MS),
  });
}

async function saveSmtpSettings(payload: SmtpConfigIn): Promise<SmtpConfigOut> {
  return fetchJson<SmtpConfigOut>("/settings/smtp", {
    body: JSON.stringify(payload),
    headers: { "Content-Type": "application/json" },
    method: "PUT",
  });
}

async function deleteSmtpSettings(): Promise<void> {
  const response = await fetch("/settings/smtp", {
    credentials: "same-origin",
    method: "DELETE",
  });
  if (!response.ok) {
    throw new Error(await errorMessage(response));
  }
}

async function sendSmtpTestEmail(payload: SmtpTestEmailIn): Promise<SmtpTestEmailOut> {
  return fetchJson<SmtpTestEmailOut>("/settings/smtp/test", {
    body: JSON.stringify(payload),
    headers: { "Content-Type": "application/json" },
    method: "POST",
  });
}

async function renderAppShell(root: HTMLElement): Promise<void> {
  const session = await readSession();
  if (!session) {
    window.location.assign(loginPath);
    return;
  }
  const username = session.username;

  const content = document.createElement("div");
  const heading = document.createElement("h1");
  const menu = document.createElement("div");
  const menuButton = document.createElement("button");
  const menuPanel = document.createElement("div");
  const shell = document.createElement("div");
  const summary = document.createElement("p");
  const toolbar = document.createElement("div");
  let activeView: AppView = "health";
  let logoutErrorNode: HTMLParagraphElement | null = null;
  let unmountCurrentView: (() => void) | null = null;

  heading.textContent = `${appLogo} home-warden`;
  summary.textContent = `Signed in as ${username}.`;

  const aboutButton = document.createElement("button");
  const catalogButton = document.createElement("button");
  const dnsButton = document.createElement("button");
  const infraButton = document.createElement("button");
  const pkiButton = document.createElement("button");
  const healthButton = document.createElement("button");
  const settingsButton = document.createElement("button");
  const logoutButton = document.createElement("button");

  aboutButton.textContent = "About";
  aboutButton.type = "button";
  aboutButton.addEventListener("click", () => {
    mountView("about");
    closeMenu();
  });

  catalogButton.textContent = "Catalog";
  catalogButton.type = "button";
  catalogButton.addEventListener("click", () => {
    mountView("catalog");
    closeMenu();
  });

  healthButton.textContent = "Health dashboard";
  healthButton.type = "button";
  healthButton.addEventListener("click", () => {
    mountView("health");
    closeMenu();
  });

  dnsButton.textContent = "DNS records";
  dnsButton.type = "button";
  dnsButton.addEventListener("click", () => {
    mountView("dns");
    closeMenu();
  });

  infraButton.textContent = "Infrastructure";
  infraButton.type = "button";
  infraButton.addEventListener("click", () => {
    mountView("infrastructure");
    closeMenu();
  });

  pkiButton.textContent = "Client certificates";
  pkiButton.type = "button";
  pkiButton.addEventListener("click", () => {
    mountView("pki");
    closeMenu();
  });

  settingsButton.textContent = "Settings";
  settingsButton.type = "button";
  settingsButton.addEventListener("click", () => {
    mountView("settings");
    closeMenu();
  });

  logoutButton.textContent = "Log out";
  logoutButton.type = "button";
  logoutButton.addEventListener("click", () => {
    logoutButton.disabled = true;
    logout()
      .then(() => {
        unmountCurrentView?.();
      })
      .catch((error: unknown) => {
        const message = error instanceof Error ? error.message : "Log out failed";
        logoutErrorNode?.remove();
        logoutErrorNode = document.createElement("p");
        logoutErrorNode.classList.add("error-banner");
        logoutErrorNode.textContent = message;
        root.append(logoutErrorNode);
      })
      .finally(() => {
        logoutButton.disabled = false;
      });
  });

  menuButton.classList.add("menu-button");
  menuButton.textContent = "☰";
  menuButton.type = "button";
  menuButton.setAttribute("aria-expanded", "false");
  menuButton.setAttribute("aria-label", "Menu");
  menuButton.addEventListener("click", () => {
    setMenuOpen(Boolean(menuPanel.hidden));
  });

  menuPanel.classList.add("menu-panel");
  menuPanel.hidden = true;
  menuPanel.append(healthButton, catalogButton, dnsButton, infraButton, pkiButton, settingsButton, aboutButton);

  menu.classList.add("menu");
  menu.append(menuButton, menuPanel);

  // Close the menu on an outside click -- registered once here rather than
  // added/removed per open/close so there's nothing to leak on unmount.
  document.addEventListener("click", (event) => {
    if (!menuPanel.hidden && !menu.contains(event.target as Node)) {
      setMenuOpen(false);
    }
  });

  const headerBar = document.createElement("div");
  headerBar.classList.add("header-bar");
  headerBar.append(menu, heading, logoutButton);

  toolbar.classList.add("toolbar");
  content.append(summary);
  toolbar.append(headerBar, content);

  root.replaceChildren(toolbar, shell);
  mountView(activeView);

  function closeMenu(): void {
    setMenuOpen(false);
  }

  function setMenuOpen(open: boolean): void {
    menuPanel.hidden = !open;
    menuButton.setAttribute("aria-expanded", String(open));
  }

  function mountView(view: AppView): void {
    if (activeView === view && unmountCurrentView) {
      return;
    }

    unmountCurrentView?.();
    activeView = view;
    aboutButton.disabled = activeView === "about";
    catalogButton.disabled = activeView === "catalog";
    dnsButton.disabled = activeView === "dns";
    healthButton.disabled = activeView === "health";
    infraButton.disabled = activeView === "infrastructure";
    pkiButton.disabled = activeView === "pki";
    settingsButton.disabled = activeView === "settings";
    unmountCurrentView =
      activeView === "catalog"
        ? mountCatalogManager(shell)
        : activeView === "about"
          ? mountAboutPanel(shell, username)
          : activeView === "settings"
            ? mountSettingsPanel(shell)
            : activeView === "dns"
              ? mountDnsView(shell)
              : activeView === "infrastructure"
                ? mountInfrastructureView(shell)
                : activeView === "pki"
                  ? mountPkiView(shell)
                  : mountHealthDashboard(shell);
  }
}


function scopesFromManagedBy(managedBy: ManagedBy | null | undefined): { scope: UnitScope; unitScopes: UnitScope[] } {
  if (managedBy === undefined || managedBy === null) {
    return { scope: "", unitScopes: [] };
  }
  const units = managedBy["units"];
  const unitScopes: UnitScope[] = [];
  if (Array.isArray(units)) {
    for (const item of units) {
      if (typeof item === "object" && item !== null && !Array.isArray(item)) {
        const scope = item["scope"];
        unitScopes.push(asUnitScope(typeof scope === "string" ? scope : ""));
      } else {
        unitScopes.push("");
      }
    }
  }
  const scope = managedBy["scope"];
  return { scope: asUnitScope(typeof scope === "string" ? scope : ""), unitScopes };
}

function serviceToFormState(service: ServiceEntry): FormState {
  const clientCert = service.client_cert ?? {};
  const mode = clientCert["mode"];
  const scopes = scopesFromManagedBy(service.managed_by);
  const verifyDepth = clientCert["verify_depth"];
  return {
    allowCidrs: (service.allow_cidrs ?? []).join("\n"),
    clientCertAllowCn: Array.isArray(clientCert["allow_cn"]) ? clientCert["allow_cn"].join("\n") : "",
    clientCertCaBundle: typeof clientCert["ca_bundle"] === "string" ? clientCert["ca_bundle"] : "",
    clientCertCrl: typeof clientCert["crl"] === "string" ? clientCert["crl"] : "",
    clientCertMode:
      service.client_cert === undefined
        ? ""
        : mode === "optional" || mode === "required"
          ? mode
          : "off",
    clientCertVerifyDepth: typeof verifyDepth === "number" ? String(verifyDepth) : "",
    forwardClientCert: service.forward_client_cert === true,
    forwardClientIp: service.forward_client_ip === true,
    forwardHostHeader: service.forward_host_header === true,
    gzipDisabled: service.gzip === false,
    healthExpect: service.health?.expect === "non-5xx" ? "non-5xx" : "2xx",
    healthPath: service.health?.path ?? "",
    kind: service.kind,
    managedByScope: scopes.scope,
    managedByUnitScopes: scopes.unitScopes,
    name: service.name,
    serverName: service.server_name,
    staticListingPath: service.static?.listing_path ?? "",
    staticRoot: service.static?.root ?? "",
    upstreamHost: service.upstream?.host ?? "",
    upstreamPath: service.upstream?.path ?? "/",
    upstreamPort: service.upstream ? String(service.upstream.port) : "8080",
    upstreamScheme: service.upstream?.scheme === "https" ? "https" : "http",
    websocket: service.websocket === true,
  };
}

function pkiBadge(text: string, badgeClass: string): HTMLSpanElement {
  const span = document.createElement("span");
  span.classList.add(badgeClass);
  span.textContent = text;
  return span;
}

function pkiCell(text: string): HTMLTableCellElement {
  const cell = document.createElement("td");
  cell.textContent = text;
  styleTableCell(cell);
  return cell;
}

function pkiHeaderRow(titles: string[]): HTMLTableRowElement {
  const row = document.createElement("tr");
  for (const title of titles) {
    const cell = document.createElement("th");
    cell.textContent = title;
    styleTableCell(cell, true);
    row.append(cell);
  }
  return row;
}

function pkiRow(
  label: string,
  subject: string,
  status: string,
  when: string,
  days: null | number | undefined,
  reasons: string[] | undefined,
): HTMLTableRowElement {
  const row = document.createElement("tr");
  const statusCell = document.createElement("td");
  const badge = pkiStatusBadge(status);

  // tiny-pki's reasons can carry a timestamp too: show it in the viewer's own zone, like every other one.
  badge.title = (reasons ?? []).map(localizeTimestamps).join("; ");
  styleTableCell(statusCell);
  statusCell.append(badge);
  row.append(pkiCell(label), pkiCell(subject), statusCell, pkiCell(`${when}${formatPkiDays(days)}`));
  return row;
}

function pkiStatusBadge(status: string): HTMLSpanElement {
  if (status === "ok") {
    return pkiBadge("OK", "badge--ok");
  }
  if (status === "unknown" || status === "not_configured") {
    return pkiBadge(status === "unknown" ? "Unknown" : "Not configured", "badge--skip");
  }
  return pkiBadge(status.replaceAll("_", " "), "badge--fail");
}

function styleSection(section: HTMLElement): void {
  section.classList.add("card");
}

function styleStatusBadge(node: HTMLElement, status: HealthCheck["status"]): void {
  switch (status) {
    case "fail":
      node.classList.add("badge--fail");
      return;
    case "ok":
      node.classList.add("badge--ok");
      return;
    case "skip":
      node.classList.add("badge--skip");
      return;
  }
}

function styleTable(table: HTMLTableElement): void {
  table.classList.add("table");
}

function styleTableCell(cell: HTMLTableCellElement, header = false): void {
  cell.classList.add("table__cell");
  if (header) {
    cell.classList.add("table__cell--header");
  }
}

function writeUnitScope(target: JsonObject, scope: UnitScope): void {
  // null drops the key on update. An empty string would be stored and then rejected as a bad scope.
  target["scope"] = scope === "" ? null : scope;
}

const root = document.getElementById("app");
if (root) {
  mountPage(root);
} else {
  console.error("home-warden: #app root element not found");
}
