"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";

type ParsedData = {
  errors: string[];
  warnings: string[];
  endpoints: string[];
  requestIds: string[];
  statusCodes: string[];
  accessTokens: string[];
  msisdnList: string[];
  userIds: string[];
  accountIds: string[];
  appVersions: string[];
};

type DiffResult = {
  added: string[];
  removed: string[];
  changed: string[];
  suspicious: string[];
};

type CompareMode = "human" | "strict";

type JsonErrorDetails = {
  line: number | null;
  column: number | null;
  excerpt: string | null;
  pointer: string | null;
};

type JsonParseResult =
  | { ok: true; data: unknown }
  | { ok: false; reason: string; details?: JsonErrorDetails };

type RecentCompare = {
  id: string;
  createdAt: number;
  left: string;
  right: string;
  mode: CompareMode;
  summary: {
    added: number;
    removed: number;
    changed: number;
    suspicious: number;
  };
};

type ExtractedQaData = {
  accountIds: string[];
  userIds: string[];
  msisdnList: string[];
  appVersions: string[];
  requestIds: string[];
  statuses: string[];
  codes: string[];
  messages: string[];
  endpoints: string[];
};

function parseLogs(logs: string): ParsedData {
  const lines = logs.split("\n");

  const errors = new Set<string>();
  const warnings = new Set<string>();
  const endpoints = new Set<string>();
  const requestIds = new Set<string>();
  const statusCodes = new Set<string>();
  const accessTokens = new Set<string>();
  const msisdnList = new Set<string>();
  const userIds = new Set<string>();
  const accountIds = new Set<string>();
  const appVersions = new Set<string>();

  const endpointRegex = /(\/api\/[A-Za-z0-9_./-]+)/g;
  const requestIdRegex =
    /(x-request-id|request[_ -]?id|requestId)[":= ]+([A-Za-z0-9-]+)/i;
  const statusRegex = /\b(200|201|400|401|403|404|422|500|502|503)\b/;
  const tokenRegex =
    /(access[_ -]?token|token)[":= ]+([A-Za-z0-9._-]{10,})/i;
  const msisdnRegex = /(996\d{9}|\b\d{9,12}\b)/g;
  const userIdRegex = /(user[_ -]?id|userId)[":= ]+([A-Za-z0-9_-]+)/i;
  const accountIdRegex = /(account[_ -]?id|accountId|acc[_ -]?id)[":= ]+([A-Za-z0-9_-]+)/i;
  const appVersionRegex =
    /(app[_ -]?version|appVersion|version_name|versionName|version)[":= ]+([0-9]+(?:\.[0-9]+){1,4}(?:\.[0-9]+)?)/i;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    const lower = line.toLowerCase();

    if (
      lower.includes("error") ||
      lower.includes("exception") ||
      lower.includes("fatal") ||
      lower.includes("nullpointer") ||
      lower.includes("failed") ||
      lower.includes("forbidden")
    ) {
      errors.add(line);
    }

    if (
      lower.includes("warning") ||
      lower.includes("timeout") ||
      lower.includes("deprecated")
    ) {
      warnings.add(line);
    }

    const endpointMatches = line.match(endpointRegex);
    if (endpointMatches) endpointMatches.forEach((item) => endpoints.add(item));

    const requestIdMatch = line.match(requestIdRegex);
    if (requestIdMatch?.[2]) requestIds.add(requestIdMatch[2]);

    const statusMatch = line.match(statusRegex);
    if (
      statusMatch?.[1] &&
      (lower.includes("status") ||
        lower.includes("response") ||
        lower.includes("http") ||
        lower.includes("code") ||
        line.includes("/api/"))
    ) {
      statusCodes.add(statusMatch[1]);
    }

    const tokenMatch = line.match(tokenRegex);
    if (tokenMatch?.[2]) accessTokens.add(tokenMatch[2]);

    const msisdnMatches = line.match(msisdnRegex);
    if (msisdnMatches) {
      msisdnMatches.forEach((item) => {
        if (item.length >= 9) msisdnList.add(item);
      });
    }

    const userIdMatch = line.match(userIdRegex);
    if (userIdMatch?.[2]) userIds.add(userIdMatch[2]);

    const accountIdMatch = line.match(accountIdRegex);
    if (accountIdMatch?.[2]) accountIds.add(accountIdMatch[2]);

    const appVersionMatch = line.match(appVersionRegex);
    if (appVersionMatch?.[2]) appVersions.add(appVersionMatch[2]);
  }

  return {
    errors: Array.from(errors),
    warnings: Array.from(warnings),
    endpoints: Array.from(endpoints),
    requestIds: Array.from(requestIds),
    statusCodes: Array.from(statusCodes),
    accessTokens: Array.from(accessTokens),
    msisdnList: Array.from(msisdnList),
    userIds: Array.from(userIds),
    accountIds: Array.from(accountIds),
    appVersions: Array.from(appVersions),
  };
}

function getJsonErrorDetails(value: string, error: unknown): JsonErrorDetails | undefined {
  const message = error instanceof Error ? error.message : "";
  const match = message.match(/position\s+(\d+)/i);
  const position = match ? Number(match[1]) : null;

  if (position === null || Number.isNaN(position)) {
    return undefined;
  }

  const safePosition = Math.max(0, Math.min(position, value.length));
  const before = value.slice(0, safePosition);
  const lineParts = before.split("\n");
  const line = lineParts.length;
  const column = lineParts[lineParts.length - 1].length + 1;
  const excerpt = value.split("\n")[line - 1] ?? null;
  const pointer = excerpt ? `${" ".repeat(Math.max(column - 1, 0))}^` : null;

  return { line, column, excerpt, pointer };
}

function tryParseJson(value: string): JsonParseResult {
  if (!value.trim()) {
    return { ok: false as const, reason: "Поле пустое" };
  }

  try {
    return { ok: true as const, data: JSON.parse(value) };
  } catch (error: unknown) {
    return {
      ok: false as const,
      reason: error instanceof Error ? error.message : "Некорректный JSON",
      details: getJsonErrorDetails(value, error),
    };
  }
}

function formatJsonInput(value: string) {
  const parsed = tryParseJson(value);
  if (!parsed.ok) return { ok: false as const, reason: parsed.reason };
  return { ok: true as const, value: JSON.stringify(parsed.data, null, 2) };
}

function getValueType(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function formatValue(value: unknown): string {
  if (typeof value === "string") return `"${value}"`;
  if (value === undefined) return "undefined";
  if (typeof value === "bigint") return `${value}n`;

  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function collectSuspicious(obj: unknown, path = "", result: string[] = []): string[] {
  if (obj === null) {
    result.push(`${path || "root"} = null`);
    return result;
  }

  if (obj === "") {
    result.push(`${path || "root"} = empty string`);
    return result;
  }

  if (Array.isArray(obj)) {
    if (obj.length === 0) result.push(`${path || "root"} = empty array`);
    obj.forEach((item, index) => collectSuspicious(item, `${path}[${index}]`, result));
    return result;
  }

  if (typeof obj === "object" && obj !== null) {
    const record = obj as Record<string, unknown>;
    const keys = Object.keys(record);
    if (keys.length === 0) result.push(`${path || "root"} = empty object`);
    for (const key of keys) {
      collectSuspicious(record[key], path ? `${path}.${key}` : key, result);
    }
  }

  return result;
}

function diffJson(left: unknown, right: unknown, path = "", mode: CompareMode = "human"): DiffResult {
  const added: string[] = [];
  const removed: string[] = [];
  const changed: string[] = [];
  const label = path || "root";

  const leftType = getValueType(left);
  const rightType = getValueType(right);

  if (leftType !== rightType) {
    if (mode === "strict") {
      changed.push(`${label}: type changed (${leftType} -> ${rightType})`);
    } else {
      changed.push(
        `${label}: ${formatValue(left)} -> ${formatValue(right)} (${leftType} -> ${rightType})`,
      );
    }
    return {
      added,
      removed,
      changed,
      suspicious: [...collectSuspicious(left, path), ...collectSuspicious(right, path)],
    };
  }

  if (Array.isArray(left) && Array.isArray(right)) {
    if (mode === "strict" && left.length !== right.length) {
      changed.push(`${label}: array length ${left.length} -> ${right.length}`);
    }
    const max = Math.max(left.length, right.length);
    for (let i = 0; i < max; i++) {
      if (i >= left.length) {
        added.push(
          mode === "strict"
            ? `${path}[${i}] added`
            : `${path}[${i}]: ${formatValue(right[i])}`,
        );
      } else if (i >= right.length) {
        removed.push(
          mode === "strict"
            ? `${path}[${i}] removed`
            : `${path}[${i}]: ${formatValue(left[i])}`,
        );
      }
      else {
        const child = diffJson(left[i], right[i], `${path}[${i}]`, mode);
        added.push(...child.added);
        removed.push(...child.removed);
        changed.push(...child.changed);
      }
    }

    return {
      added,
      removed,
      changed,
      suspicious: [...collectSuspicious(left, path), ...collectSuspicious(right, path)],
    };
  }

  if (typeof left === "object" && left !== null && right !== null) {
    const leftRecord = left as Record<string, unknown>;
    const rightRecord = right as Record<string, unknown>;
    const leftKeys = Object.keys(leftRecord);
    const rightKeys = Object.keys(rightRecord);

    for (const key of rightKeys) {
      if (!(key in leftRecord)) {
        const keyPath = `${path ? `${path}.` : ""}${key}`;
        added.push(mode === "strict" ? keyPath : `${keyPath}: ${formatValue(rightRecord[key])}`);
      }
    }

    for (const key of leftKeys) {
      if (!(key in rightRecord)) {
        const keyPath = `${path ? `${path}.` : ""}${key}`;
        removed.push(mode === "strict" ? keyPath : `${keyPath}: ${formatValue(leftRecord[key])}`);
      }
    }

    for (const key of leftKeys) {
      if (key in rightRecord) {
        const child = diffJson(
          leftRecord[key],
          rightRecord[key],
          path ? `${path}.${key}` : key,
          mode,
        );
        added.push(...child.added);
        removed.push(...child.removed);
        changed.push(...child.changed);
      }
    }

    return {
      added,
      removed,
      changed,
      suspicious: [...collectSuspicious(left, path), ...collectSuspicious(right, path)],
    };
  }

  if (left !== right) {
    if (mode === "strict") {
      changed.push(`${label}: ${String(left)} -> ${String(right)}`);
    } else {
      changed.push(`${label}: ${formatValue(left)} -> ${formatValue(right)}`);
    }
  }

  return {
    added,
    removed,
    changed,
    suspicious: [...collectSuspicious(left, path), ...collectSuspicious(right, path)],
  };
}

function extractQaData(obj: unknown): ExtractedQaData {
  const accountIds = new Set<string>();
  const userIds = new Set<string>();
  const msisdnList = new Set<string>();
  const appVersions = new Set<string>();
  const requestIds = new Set<string>();
  const statuses = new Set<string>();
  const codes = new Set<string>();
  const messages = new Set<string>();
  const endpoints = new Set<string>();

  function walk(value: unknown) {
    if (value === null || value === undefined) return;

    if (Array.isArray(value)) {
      value.forEach((item) => walk(item));
      return;
    }

    if (typeof value === "object") {
      for (const [key, child] of Object.entries(value)) {
        const normalizedKey = key.toLowerCase();
        const strChild =
          typeof child === "string" || typeof child === "number" ? String(child) : "";

        if (["account_id", "accountid", "acc_id", "accid"].includes(normalizedKey)) {
          if (strChild) accountIds.add(strChild);
        }

        if (["user_id", "userid"].includes(normalizedKey)) {
          if (strChild) userIds.add(strChild);
        }

        if (["msisdn", "phone", "phone_number", "phonenumber"].includes(normalizedKey)) {
          if (strChild) msisdnList.add(strChild);
        }

        if (
          ["app_version", "appversion", "version", "version_name", "versionname"].includes(
            normalizedKey
          )
        ) {
          if (strChild) appVersions.add(strChild);
        }

        if (["request_id", "requestid", "x-request-id"].includes(normalizedKey)) {
          if (strChild) requestIds.add(strChild);
        }

        if (["status", "http_status"].includes(normalizedKey)) {
          if (strChild) statuses.add(strChild);
        }

        if (["code", "error_code", "status_code"].includes(normalizedKey)) {
          if (strChild) codes.add(strChild);
        }

        if (["message", "error_message", "detail", "description"].includes(normalizedKey)) {
          if (strChild) messages.add(strChild);
        }

        if (["endpoint", "path", "url", "route"].includes(normalizedKey)) {
          if (strChild) endpoints.add(strChild);
        }

        walk(child);
      }
    }
  }

  walk(obj);

  return {
    accountIds: Array.from(accountIds),
    userIds: Array.from(userIds),
    msisdnList: Array.from(msisdnList),
    appVersions: Array.from(appVersions),
    requestIds: Array.from(requestIds),
    statuses: Array.from(statuses),
    codes: Array.from(codes),
    messages: Array.from(messages),
    endpoints: Array.from(endpoints),
  };
}

const sampleLeft = `{
  "id": 1,
  "name": "Alex",
  "icon": "url",
  "items": [1, 2, 3],
  "account_id": 445566,
  "app_version": "4.18.0"
}`;

const sampleRight = `{
  "id": 1,
  "name": "Alexey",
  "icon": null,
  "items": [1, 2],
  "account_id": 445566,
  "app_version": "4.19.0",
  "user_id": 99881
}`;

const sampleJson = `{
  "status": 403,
  "code": "USER_BLOCKED",
  "message": "User is blocked",
  "request_id": "abc-123-xyz",
  "account_id": 445566,
  "user_id": 99881,
  "msisdn": "996555123456",
  "app_version": "4.19.0",
  "endpoint": "/api/payment/init",
  "data": {
    "icon": null,
    "items": []
  }
}`;

export default function QAToolTabs() {
  const [tab, setTab] = useState<"logs" | "json" | "compare">("logs");
  const [logs, setLogs] = useState("");
  const [jsonInput, setJsonInput] = useState("");
  const [leftJson, setLeftJson] = useState("");
  const [rightJson, setRightJson] = useState("");
  const [activeEditor, setActiveEditor] = useState<"single" | "left" | "right" | null>(null);
  const [compareMode, setCompareMode] = useState<CompareMode>("human");
  const [recentCompares, setRecentCompares] = useState<RecentCompare[]>(() => {
    if (typeof window === "undefined") return [];
    try {
      const raw = localStorage.getItem("qa.compare.recent");
      if (!raw) return [];
      const parsed = JSON.parse(raw) as RecentCompare[];
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  });
  const [compareState, setCompareState] = useState<{
    ran: boolean;
    diff: DiffResult | null;
  }>({
    ran: false,
    diff: null,
  });

  const leftRef = useRef<HTMLTextAreaElement | null>(null);
  const rightRef = useRef<HTMLTextAreaElement | null>(null);
  const compareResultRef = useRef<HTMLDivElement | null>(null);

  const parsedLogs = useMemo(() => parseLogs(logs), [logs]);
  const leftParsed = useMemo(() => tryParseJson(leftJson), [leftJson]);
  const rightParsed = useMemo(() => tryParseJson(rightJson), [rightJson]);

  const parsedSingleJson = useMemo(() => {
    const parsed = tryParseJson(jsonInput);
    if (!parsed.ok) return parsed;
    return {
      ok: true as const,
      data: parsed.data,
      suspicious: collectSuspicious(parsed.data),
      qaData: extractQaData(parsed.data),
    };
  }, [jsonInput]);

  useEffect(() => {
    localStorage.setItem("qa.compare.recent", JSON.stringify(recentCompares));
  }, [recentCompares]);

  useEffect(() => {
    if (!compareState.diff) return;
    compareResultRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [compareState.diff]);

  const runCompare = useCallback(() => {
    if (!leftParsed.ok || !rightParsed.ok) {
      setCompareState({ ran: true, diff: null });
      return;
    }

    const diff = diffJson(leftParsed.data, rightParsed.data, "", compareMode);
    setCompareState({
      ran: true,
      diff,
    });

    const entry: RecentCompare = {
      id: `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`,
      createdAt: Date.now(),
      left: leftJson,
      right: rightJson,
      mode: compareMode,
      summary: {
        added: diff.added.length,
        removed: diff.removed.length,
        changed: diff.changed.length,
        suspicious: diff.suspicious.length,
      },
    };

    setRecentCompares((prev) => [entry, ...prev].slice(0, 5));
  }, [leftParsed, rightParsed, compareMode, leftJson, rightJson]);

  const handleExportCompare = useCallback(() => {
    if (!compareState.diff) return;
    const payload = {
      createdAt: new Date().toISOString(),
      mode: compareMode,
      left: leftJson,
      right: rightJson,
      diff: compareState.diff,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `qa-compare-${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }, [compareState.diff, compareMode, leftJson, rightJson]);

  const handleFormatLeft = useCallback(() => {
    const res = formatJsonInput(leftJson);
    if (res.ok) {
      setLeftJson(res.value);
      setCompareState({ ran: false, diff: null });
    }
  }, [leftJson]);

  const handleFormatRight = useCallback(() => {
    const res = formatJsonInput(rightJson);
    if (res.ok) {
      setRightJson(res.value);
      setCompareState({ ran: false, diff: null });
    }
  }, [rightJson]);

  const handleFormatSingleJson = useCallback(() => {
    const res = formatJsonInput(jsonInput);
    if (res.ok) setJsonInput(res.value);
  }, [jsonInput]);

  const insertSampleCompare = useCallback(() => {
    setLeftJson(sampleLeft);
    setRightJson(sampleRight);
    setCompareState({ ran: false, diff: null });
  }, []);

  const insertSampleJson = useCallback(() => {
    setJsonInput(sampleJson);
  }, []);

  const handleCompareModeChange = useCallback(
    (mode: CompareMode) => {
      setCompareMode(mode);
      if (compareState.ran && leftParsed.ok && rightParsed.ok) {
        setCompareState({
          ran: true,
          diff: diffJson(leftParsed.data, rightParsed.data, "", mode),
        });
      }
    },
    [compareState.ran, leftParsed, rightParsed],
  );

  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      const isCmd = event.metaKey || event.ctrlKey;
      if (!isCmd) return;

      if (event.key === "Enter") {
        event.preventDefault();
        runCompare();
      }

      if (event.shiftKey && event.key.toLowerCase() === "f") {
        event.preventDefault();
        if (activeEditor === "left") handleFormatLeft();
        if (activeEditor === "right") handleFormatRight();
        if (activeEditor === "single") handleFormatSingleJson();
      }
    };

    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [activeEditor, runCompare, handleFormatLeft, handleFormatRight, handleFormatSingleJson]);

  return (
    <div style={{ minHeight: "100vh", background: "#0a0a0a", color: "white", padding: 20 }}>
      <div style={{ maxWidth: 1280, margin: "0 auto" }}>
        <h1 style={{ fontSize: 32, marginBottom: 8 }}>QA Tool Panel 🚀</h1>
        <p style={{ color: "#94a3b8", marginBottom: 20 }}>
          Логи, JSON и compare в одном месте
        </p>

        <div style={{ display: "flex", gap: 12, marginBottom: 20, flexWrap: "wrap" }}>
          <TabButton active={tab === "logs"} onClick={() => setTab("logs")}>
            Logs
          </TabButton>
          <TabButton active={tab === "json"} onClick={() => setTab("json")}>
            JSON
          </TabButton>
          <TabButton active={tab === "compare"} onClick={() => setTab("compare")}>
            Compare
          </TabButton>
        </div>

        {tab === "logs" && (
          <div style={{ display: "grid", gridTemplateColumns: "1.1fr 1fr", gap: 16 }}>
            <Panel title="Logs input">
              <textarea
                value={logs}
                onChange={(e) => setLogs(e.target.value)}
                placeholder="Вставь Logcat / Charles / Kibana"
                style={textareaStyle(520)}
              />
            </Panel>

            <div style={{ display: "grid", gap: 16 }}>
              <InfoCard title="Errors" color="#ef4444" items={parsedLogs.errors} />
              <InfoCard title="Warnings" color="#f59e0b" items={parsedLogs.warnings} />
              <InfoCard title="Endpoints" color="#22c55e" items={parsedLogs.endpoints} />
              <InfoCard title="Request IDs" color="#38bdf8" items={parsedLogs.requestIds} />
              <InfoCard title="Status Codes" color="#fb923c" items={parsedLogs.statusCodes} />
              <InfoCard title="Access Tokens" color="#a78bfa" items={parsedLogs.accessTokens} />
              <InfoCard title="MSISDN" color="#14b8a6" items={parsedLogs.msisdnList} />
              <InfoCard title="User IDs" color="#f472b6" items={parsedLogs.userIds} />
              <InfoCard title="Account IDs" color="#c084fc" items={parsedLogs.accountIds} />
              <InfoCard title="App Versions" color="#60a5fa" items={parsedLogs.appVersions} />
            </div>
          </div>
        )}

        {tab === "json" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
            <Panel title="JSON input">
              <div style={{ display: "flex", gap: 10, marginBottom: 12, flexWrap: "wrap" }}>
                <ActionButton onClick={handleFormatSingleJson}>Format JSON</ActionButton>
                <ActionButton onClick={insertSampleJson}>Insert sample</ActionButton>
              </div>
              <textarea
                value={jsonInput}
                onFocus={() => setActiveEditor("single")}
                onChange={(e) => setJsonInput(e.target.value)}
                placeholder="Вставь JSON"
                style={textareaStyle(520)}
              />
            </Panel>

            <Panel title="JSON result">
              {!jsonInput.trim() ? (
                <div style={{ color: "#64748b" }}>Вставь JSON для анализа</div>
              ) : !parsedSingleJson.ok ? (
                <div style={{ color: "#ef4444" }}>{parsedSingleJson.reason}</div>
              ) : (
                <div style={{ display: "grid", gap: 16 }}>
                  <QaDataCard data={parsedSingleJson.qaData} />
                  <InfoCard
                    title="Suspicious fields"
                    color="#f59e0b"
                    items={parsedSingleJson.suspicious}
                  />
                  <div>
                    <div style={{ marginBottom: 8, color: "#93c5fd", fontWeight: 700 }}>
                      Pretty JSON
                    </div>
                    <pre style={preStyle}>
                      {JSON.stringify(parsedSingleJson.data, null, 2)}
                    </pre>
                  </div>
                </div>
              )}
            </Panel>
          </div>
        )}

        {tab === "compare" && (
          <>
            <CompareStatusBanner
              status={getCompareStatus(leftParsed, rightParsed, compareState)}
            />
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
              <Panel title="Left / Right JSON">
                <div style={{ display: "flex", gap: 10, marginBottom: 12, flexWrap: "wrap" }}>
                  <StatusPill label="Left JSON" status={getStatusLabel(leftParsed)} />
                  <StatusPill label="Right JSON" status={getStatusLabel(rightParsed)} />
                </div>

                <div style={{ display: "flex", gap: 10, marginBottom: 12, flexWrap: "wrap" }}>
                  <ToggleButton
                    active={compareMode === "human"}
                    onClick={() => handleCompareModeChange("human")}
                  >
                    Human diff
                  </ToggleButton>
                  <ToggleButton
                    active={compareMode === "strict"}
                    onClick={() => handleCompareModeChange("strict")}
                  >
                    Strict diff
                  </ToggleButton>
                </div>

                <div style={{ display: "flex", gap: 10, marginBottom: 12, flexWrap: "wrap" }}>
                  <ActionButton onClick={handleFormatLeft} disabled={!leftParsed.ok}>
                    Format left
                  </ActionButton>
                  <ActionButton onClick={handleFormatRight} disabled={!rightParsed.ok}>
                    Format right
                  </ActionButton>
                  <ActionButton onClick={insertSampleCompare}>Insert sample</ActionButton>
                  <ActionButton onClick={handleExportCompare} disabled={!compareState.diff}>
                    Export result
                  </ActionButton>
                  <PrimaryActionButton
                    onClick={runCompare}
                    disabled={!leftParsed.ok || !rightParsed.ok}
                  >
                    Compare
                  </PrimaryActionButton>
                </div>

                {(() => {
                  const status = getStatusLabel(leftParsed);
                  return (
                    <div
                      style={{
                        marginBottom: 8,
                        color:
                          status === "valid"
                            ? "#22c55e"
                            : status === "empty"
                              ? "#94a3b8"
                              : "#f97316",
                      }}
                    >
                      Left JSON{" "}
                      {status === "valid"
                        ? "valid"
                        : status === "empty"
                          ? "empty"
                          : !leftParsed.ok
                            ? leftParsed.reason
                            : "invalid"}
                    </div>
                  );
                })()}
                <textarea
                  ref={leftRef}
                  value={leftJson}
                  onFocus={() => setActiveEditor("left")}
                  onChange={(e) => {
                    setLeftJson(e.target.value);
                    setCompareState({ ran: false, diff: null });
                  }}
                  placeholder="Старый JSON"
                  style={textareaStyle(220, {
                    borderColor:
                      (() => {
                        const status = getStatusLabel(leftParsed);
                        if (status === "valid") return "#14532d";
                        if (status === "empty") return "#334155";
                        return "#7f1d1d";
                      })(),
                  })}
                />
                {compareState.ran && getStatusLabel(leftParsed) === "invalid" && (
                  <JsonErrorCard label="Left JSON" parsed={leftParsed} />
                )}

                <HighlightedJsonPreview
                  title="Left JSON highlights"
                  jsonText={leftJson}
                  highlightKeys={getHighlightKeys(compareState.diff)}
                />

                {(() => {
                  const status = getStatusLabel(rightParsed);
                  return (
                    <div
                      style={{
                        marginTop: 16,
                        marginBottom: 8,
                        color:
                          status === "valid"
                            ? "#22c55e"
                            : status === "empty"
                              ? "#94a3b8"
                              : "#f97316",
                      }}
                    >
                      Right JSON{" "}
                      {status === "valid"
                        ? "valid"
                        : status === "empty"
                          ? "empty"
                          : !rightParsed.ok
                            ? rightParsed.reason
                            : "invalid"}
                    </div>
                  );
                })()}
                <textarea
                  ref={rightRef}
                  value={rightJson}
                  onFocus={() => setActiveEditor("right")}
                  onChange={(e) => {
                    setRightJson(e.target.value);
                    setCompareState({ ran: false, diff: null });
                  }}
                  placeholder="Новый JSON"
                  style={textareaStyle(220, {
                    borderColor:
                      (() => {
                        const status = getStatusLabel(rightParsed);
                        if (status === "valid") return "#14532d";
                        if (status === "empty") return "#334155";
                        return "#7f1d1d";
                      })(),
                  })}
                />
                {compareState.ran && getStatusLabel(rightParsed) === "invalid" && (
                  <JsonErrorCard label="Right JSON" parsed={rightParsed} />
                )}

                <HighlightedJsonPreview
                  title="Right JSON highlights"
                  jsonText={rightJson}
                  highlightKeys={getHighlightKeys(compareState.diff)}
                />

                {recentCompares.length > 0 && (
                  <div style={{ marginTop: 16 }}>
                    <div style={{ color: "#93c5fd", fontWeight: 700, marginBottom: 8 }}>
                      Recent compares
                    </div>
                    <div style={{ display: "grid", gap: 8 }}>
                      {recentCompares.map((item) => (
                        <div
                          key={item.id}
                          style={{
                            border: "1px solid #1f2937",
                            background: "#0f172a",
                            borderRadius: 10,
                            padding: 10,
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 10,
                          }}
                        >
                          <div style={{ fontSize: 12, color: "#cbd5e1" }}>
                            {formatCompareTimestamp(item.createdAt)} ·{" "}
                            {item.mode === "human" ? "Human" : "Strict"} · +
                            {item.summary.added} / -{item.summary.removed} / ~
                            {item.summary.changed}
                          </div>
                          <div style={{ display: "flex", gap: 8 }}>
                            <MiniButton
                              onClick={() => {
                                setLeftJson(item.left);
                                setRightJson(item.right);
                                setCompareMode(item.mode);
                                setCompareState({ ran: false, diff: null });
                              }}
                            >
                              Load
                            </MiniButton>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </Panel>

              <div ref={compareResultRef}>
                <Panel title="Compare result">
                  {!compareState.ran ? (
                    <div style={{ color: "#64748b" }}>
                      Нажми Compare или Insert sample для проверки
                    </div>
                  ) : !leftParsed.ok || !rightParsed.ok ? (
                    <div style={{ display: "grid", gap: 10 }}>
                      {!leftParsed.ok && (
                        <div style={{ color: "#ef4444" }}>Left JSON: {leftParsed.reason}</div>
                      )}
                      {!rightParsed.ok && (
                        <div style={{ color: "#ef4444" }}>Right JSON: {rightParsed.reason}</div>
                      )}
                    </div>
                  ) : compareState.diff ? (
                    <div style={{ display: "grid", gap: 16 }}>
                      <DiffListCard
                        title="Added"
                        color="#22c55e"
                        items={compareState.diff.added}
                        onCopyPath={copyPath}
                        onJumpLeft={(path) => jumpToPath(path, "left", leftJson, leftRef)}
                        onJumpRight={(path) => jumpToPath(path, "right", rightJson, rightRef)}
                        autoScroll={getFirstDiffBucket(compareState.diff) === "added"}
                      />
                      <DiffListCard
                        title="Removed"
                        color="#ef4444"
                        items={compareState.diff.removed}
                        onCopyPath={copyPath}
                        onJumpLeft={(path) => jumpToPath(path, "left", leftJson, leftRef)}
                        onJumpRight={(path) => jumpToPath(path, "right", rightJson, rightRef)}
                        autoScroll={getFirstDiffBucket(compareState.diff) === "removed"}
                      />
                      <DiffListCard
                        title="Changed"
                        color="#f59e0b"
                        items={compareState.diff.changed}
                        onCopyPath={copyPath}
                        onJumpLeft={(path) => jumpToPath(path, "left", leftJson, leftRef)}
                        onJumpRight={(path) => jumpToPath(path, "right", rightJson, rightRef)}
                        autoScroll={getFirstDiffBucket(compareState.diff) === "changed"}
                      />
                      <DiffListCard
                        title="Suspicious"
                        color="#38bdf8"
                        items={[...new Set(compareState.diff.suspicious)]}
                        onCopyPath={copyPath}
                        onJumpLeft={(path) => jumpToPath(path, "left", leftJson, leftRef)}
                        onJumpRight={(path) => jumpToPath(path, "right", rightJson, rightRef)}
                        autoScroll={getFirstDiffBucket(compareState.diff) === "suspicious"}
                      />
                    </div>
                  ) : null}
                </Panel>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function QaDataCard({ data }: { data: ExtractedQaData }) {
  return (
    <div
      style={{
        background: "#111",
        border: "1px solid #2a2a2a",
        borderRadius: 10,
        padding: 14,
      }}
    >
      <div style={{ color: "#22c55e", marginBottom: 10, fontSize: 16, fontWeight: 700 }}>
        QA DATA
      </div>

      <div style={{ display: "grid", gap: 10 }}>
        <QaField label="Account IDs" values={data.accountIds} />
        <QaField label="User IDs" values={data.userIds} />
        <QaField label="MSISDN" values={data.msisdnList} />
        <QaField label="App Versions" values={data.appVersions} />
        <QaField label="Request IDs" values={data.requestIds} />
        <QaField label="Statuses" values={data.statuses} />
        <QaField label="Codes" values={data.codes} />
        <QaField label="Messages" values={data.messages} />
        <QaField label="Endpoints" values={data.endpoints} />
      </div>
    </div>
  );
}

function QaField({ label, values }: { label: string; values: string[] }) {
  return (
    <div
      style={{
        background: "#181818",
        border: "1px solid #2f2f2f",
        borderRadius: 8,
        padding: 10,
      }}
    >
      <div style={{ color: "#94a3b8", fontSize: 12, marginBottom: 6 }}>{label}</div>
      {values.length === 0 ? (
        <div style={{ color: "#666" }}>Ничего не найдено</div>
      ) : (
        values.map((value, index) => (
          <div key={index} style={{ color: "#e5e7eb", wordBreak: "break-all", fontSize: 14 }}>
            {value}
          </div>
        ))
      )}
    </div>
  );
}

function TabButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      style={{
        padding: "10px 18px",
        borderRadius: 10,
        border: active ? "1px solid #fb923c" : "1px solid #333",
        background: active ? "rgba(251,146,60,0.15)" : "#111",
        color: "white",
        cursor: "pointer",
        fontWeight: 700,
      }}
    >
      {children}
    </button>
  );
}

function PrimaryActionButton({
  onClick,
  children,
  disabled,
}: {
  onClick: () => void;
  children: React.ReactNode;
  disabled?: boolean;
}) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      style={{
        padding: "8px 16px",
        borderRadius: 8,
        border: "1px solid #fb923c",
        background: disabled ? "rgba(251,146,60,0.12)" : "rgba(251,146,60,0.2)",
        color: disabled ? "#fdba74" : "#fff7ed",
        cursor: disabled ? "not-allowed" : "pointer",
        fontWeight: 700,
      }}
    >
      {children}
    </button>
  );
}

function ToggleButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      style={{
        padding: "6px 12px",
        borderRadius: 999,
        border: active ? "1px solid #38bdf8" : "1px solid #334155",
        background: active ? "rgba(56,189,248,0.18)" : "rgba(15,23,42,0.7)",
        color: active ? "#e0f2fe" : "#cbd5e1",
        cursor: "pointer",
        fontWeight: 600,
        fontSize: 12,
      }}
    >
      {children}
    </button>
  );
}

function ActionButton({
  onClick,
  children,
  disabled,
}: {
  onClick: () => void;
  children: React.ReactNode;
  disabled?: boolean;
}) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      style={{
        padding: "8px 14px",
        borderRadius: 8,
        border: "1px solid #333",
        background: disabled ? "#151515" : "#181818",
        color: disabled ? "#6b7280" : "white",
        cursor: disabled ? "not-allowed" : "pointer",
        fontWeight: 600,
      }}
    >
      {children}
    </button>
  );
}

function MiniButton({
  onClick,
  children,
}: {
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      style={{
        padding: "4px 10px",
        borderRadius: 999,
        border: "1px solid #334155",
        background: "#0f172a",
        color: "#e2e8f0",
        cursor: "pointer",
        fontSize: 11,
        fontWeight: 600,
      }}
    >
      {children}
    </button>
  );
}

function Panel({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div
      style={{
        background: "#111",
        border: "1px solid #2a2a2a",
        borderRadius: 12,
        padding: 16,
      }}
    >
      <div style={{ marginBottom: 12, fontWeight: 700, color: "#cbd5e1" }}>{title}</div>
      {children}
    </div>
  );
}

function InfoCard({
  title,
  items,
  color,
}: {
  title: string;
  items: string[];
  color: string;
}) {
  return (
    <div
      style={{
        background: "#111",
        border: "1px solid #2a2a2a",
        borderRadius: 10,
        padding: 14,
      }}
    >
      <div style={{ color, marginBottom: 10, fontSize: 16, fontWeight: 700 }}>{title}</div>

      {items.length === 0 ? (
        <div style={{ color: "#666" }}>Ничего не найдено</div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {items.map((item, i) => (
            <div
              key={i}
              style={{
                background: "#181818",
                border: "1px solid #2f2f2f",
                borderRadius: 8,
                padding: 10,
                color: "#e5e7eb",
                wordBreak: "break-all",
                fontSize: 14,
              }}
            >
              {item}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

type CompareStatus = {
  tone: "ready" | "error" | "idle";
  text: string;
};

function getStatusLabel(parsed: JsonParseResult): "valid" | "invalid" | "empty" {
  if (parsed.ok) return "valid";
  if (parsed.reason === "Поле пустое") return "empty";
  return "invalid";
}

function getCompareStatus(
  left: JsonParseResult,
  right: JsonParseResult,
  state: { ran: boolean; diff: DiffResult | null },
): CompareStatus {
  if (!left.ok && left.reason === "Поле пустое") {
    return { tone: "idle", text: "Заполни Left JSON для сравнения" };
  }
  if (!right.ok && right.reason === "Поле пустое") {
    return { tone: "idle", text: "Заполни Right JSON для сравнения" };
  }
  if (!left.ok || !right.ok) {
    return { tone: "error", text: "JSON содержит ошибки, сравнение невозможно" };
  }
  if (!state.ran) {
    return { tone: "idle", text: "Готово к сравнению" };
  }
  if (state.diff) {
    return { tone: "ready", text: "Сравнение выполнено" };
  }
  return { tone: "idle", text: "Нажми Compare для результата" };
}

function CompareStatusBanner({ status }: { status: CompareStatus }) {
  const styles =
    status.tone === "ready"
      ? { color: "#86efac", border: "#14532d", background: "rgba(20,83,45,0.18)" }
      : status.tone === "error"
        ? { color: "#fca5a5", border: "#7f1d1d", background: "rgba(127,29,29,0.18)" }
        : { color: "#cbd5e1", border: "#334155", background: "rgba(30,41,59,0.35)" };

  return (
    <div
      style={{
        marginBottom: 16,
        border: `1px solid ${styles.border}`,
        background: styles.background,
        color: styles.color,
        borderRadius: 12,
        padding: "10px 14px",
        fontWeight: 700,
      }}
    >
      {status.text}
    </div>
  );
}

function StatusPill({
  label,
  status,
}: {
  label: string;
  status: "valid" | "invalid" | "empty";
}) {
  const styles =
    status === "valid"
      ? { color: "#86efac", border: "#14532d", background: "rgba(20,83,45,0.18)" }
      : status === "invalid"
        ? { color: "#fca5a5", border: "#7f1d1d", background: "rgba(127,29,29,0.18)" }
        : { color: "#cbd5e1", border: "#334155", background: "rgba(30,41,59,0.35)" };

  return (
    <div
      style={{
        border: `1px solid ${styles.border}`,
        background: styles.background,
        color: styles.color,
        borderRadius: 999,
        padding: "6px 12px",
        fontSize: 12,
        fontWeight: 700,
      }}
    >
      {label} {status}
    </div>
  );
}

function JsonErrorCard({ label, parsed }: { label: string; parsed: JsonParseResult }) {
  if (parsed.ok) return null;
  const details = parsed.details;

  return (
    <div
      style={{
        marginTop: 10,
        background: "#1f1010",
        border: "1px solid #7f1d1d",
        borderRadius: 10,
        padding: 12,
        color: "#fecaca",
      }}
    >
      <div style={{ fontWeight: 700, marginBottom: 6 }}>
        {label} invalid
        {details?.line && details?.column ? ` at line ${details.line}, column ${details.column}` : ""}
      </div>
      <div style={{ color: "#fca5a5", marginBottom: details?.excerpt ? 10 : 0 }}>
        {parsed.reason}
      </div>
      {details?.excerpt && details?.pointer && (
        <pre
          style={{
            margin: 0,
            padding: 10,
            borderRadius: 8,
            background: "#0a0a0a",
            border: "1px solid #3f1d1d",
            color: "#f3f4f6",
            overflowX: "auto",
            fontSize: 13,
          }}
        >
          {details.excerpt}
          {"\n"}
          {details.pointer}
        </pre>
      )}
    </div>
  );
}

function extractPathFromDiffItem(item: string): string {
  const colonIndex = item.indexOf(":");
  if (colonIndex !== -1) return item.slice(0, colonIndex).trim();
  const match = item.match(/^(.*?)(\s+added|\s+removed)$/);
  if (match) return match[1].trim();
  return item.trim();
}

function getHighlightKeys(diff: DiffResult | null): string[] {
  if (!diff) return [];
  const items = [...diff.added, ...diff.removed, ...diff.changed];
  const keys = items
    .map((item) => {
      const path = extractPathFromDiffItem(item);
      const last = path.split(".").pop() || path;
      return last.replace(/\[\d+\]/g, "");
    })
    .filter((key) => key && key !== "root");
  return Array.from(new Set(keys));
}

function HighlightedJsonPreview({
  title,
  jsonText,
  highlightKeys,
}: {
  title: string;
  jsonText: string;
  highlightKeys: string[];
}) {
  if (!jsonText.trim()) return null;
  const parsed = tryParseJson(jsonText);
  if (!parsed.ok) return null;

  const pretty = JSON.stringify(parsed.data, null, 2);
  const lines = pretty.split("\n");

  return (
    <div style={{ marginTop: 12 }}>
      <div style={{ marginBottom: 6, color: "#93c5fd", fontWeight: 700 }}>{title}</div>
      <div
        style={{
          background: "#0a0a0a",
          border: "1px solid #1f2937",
          borderRadius: 8,
          padding: 10,
          maxHeight: 200,
          overflow: "auto",
          fontFamily: "monospace",
          fontSize: 12,
          color: "#e2e8f0",
          whiteSpace: "pre",
        }}
      >
        {lines.map((line, index) => {
          const hit = highlightKeys.some((key) => line.includes(`"${key}"`));
          return (
            <div
              key={index}
              style={{
                background: hit ? "rgba(250,204,21,0.15)" : "transparent",
                borderRadius: 4,
                padding: "0 4px",
              }}
            >
              {line}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function DiffListCard({
  title,
  color,
  items,
  onCopyPath,
  onJumpLeft,
  onJumpRight,
  autoScroll,
}: {
  title: string;
  color: string;
  items: string[];
  onCopyPath: (path: string) => void;
  onJumpLeft: (path: string) => void;
  onJumpRight: (path: string) => void;
  autoScroll?: boolean;
}) {
  const [expanded, setExpanded] = useState(false);
  const limit = 3;
  const visibleItems = expanded ? items : items.slice(0, limit);
  const hasMore = items.length > limit;
  const cardRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (autoScroll && items.length > 0) {
      cardRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, [autoScroll, items.length]);

  return (
    <div
      ref={cardRef}
      style={{
        background: "#111",
        border: "1px solid #2a2a2a",
        borderRadius: 10,
        padding: 14,
      }}
    >
      <div style={{ color, marginBottom: 10, fontSize: 16, fontWeight: 700 }}>{title}</div>

      {items.length === 0 ? (
        <div style={{ color: "#666" }}>Ничего не найдено</div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {visibleItems.map((item, i) => {
            const path = extractPathFromDiffItem(item);
            return (
              <div
                key={`${item}-${i}`}
                style={{
                  background: "#181818",
                  border: "1px solid #2f2f2f",
                  borderRadius: 8,
                  padding: 10,
                  color: "#e5e7eb",
                  wordBreak: "break-all",
                  fontSize: 14,
                  display: "flex",
                  gap: 8,
                  alignItems: "flex-start",
                }}
              >
                <div style={{ flex: 1 }}>{item}</div>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  <MiniButton onClick={() => onCopyPath(path)}>Copy path</MiniButton>
                  <MiniButton onClick={() => onJumpLeft(path)}>Left</MiniButton>
                  <MiniButton onClick={() => onJumpRight(path)}>Right</MiniButton>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {hasMore && (
        <div style={{ marginTop: 10 }}>
          <MiniButton onClick={() => setExpanded((prev) => !prev)}>
            {expanded ? "Hide" : "Show all"}
          </MiniButton>
        </div>
      )}
    </div>
  );
}

function copyPath(path: string) {
  if (!path) return;
  navigator.clipboard?.writeText(path);
}

function findPathIndex(jsonText: string, path: string): number {
  if (!jsonText) return -1;
  const normalized = extractPathFromDiffItem(path);
  const lastSegment = normalized.split(".").pop() || normalized;
  const key = lastSegment.replace(/\[\d+\]/g, "");
  const target = key ? `"${key}"` : normalized;
  return jsonText.indexOf(target);
}

function jumpToPath(
  path: string,
  side: "left" | "right",
  jsonText: string,
  ref: { current: HTMLTextAreaElement | null },
) {
  const index = findPathIndex(jsonText, path);
  if (index < 0) return;
  const el = ref.current;
  if (!el) return;
  el.focus();
  const end = Math.min(index + 120, jsonText.length);
  el.setSelectionRange(index, end);
}

function getFirstDiffBucket(diff: DiffResult | null): keyof DiffResult | null {
  if (!diff) return null;
  if (diff.added.length) return "added";
  if (diff.removed.length) return "removed";
  if (diff.changed.length) return "changed";
  if (diff.suspicious.length) return "suspicious";
  return null;
}

function formatCompareTimestamp(timestamp: number): string {
  const date = new Date(timestamp);
  const time = date.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
  const day = date.toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit" });
  return `${day} ${time}`;
}

function textareaStyle(
  height: number,
  overrides: Partial<React.CSSProperties> = {},
): React.CSSProperties {
  return {
    width: "100%",
    height,
    padding: 12,
    color: "white",
    background: "#0a0a0a",
    border: "1px solid #333",
    borderRadius: 8,
    resize: "none",
    ...overrides,
  };
}

const preStyle: React.CSSProperties = {
  background: "#0a0a0a",
  border: "1px solid #333",
  borderRadius: 8,
  padding: 12,
  color: "#e5e7eb",
  maxHeight: 360,
  overflow: "auto",
  fontSize: 13,
};
