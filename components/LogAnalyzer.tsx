"use client";

import { useMemo, useState } from "react";

type ParsedData = {
  errors: string[];
  warnings: string[];
  endpoints: string[];
  requestIds: string[];
  statusCodes: string[];
  accessTokens: string[];
  msisdnList: string[];
  userIds: string[];
};

export default function LogAnalyzer() {
  const [logs, setLogs] = useState("");

  const parsed = useMemo<ParsedData>(() => {
    const lines = logs.split("\n");

    const errors = new Set<string>();
    const warnings = new Set<string>();
    const endpoints = new Set<string>();
    const requestIds = new Set<string>();
    const statusCodes = new Set<string>();
    const accessTokens = new Set<string>();
    const msisdnList = new Set<string>();
    const userIds = new Set<string>();

    const endpointRegex = /(\/api\/[A-Za-z0-9_./-]+)/g;
    const requestIdRegex =
      /(x-request-id|request[_ -]?id|requestId)[":= ]+([A-Za-z0-9-]+)/i;
    const statusRegex = /\b(200|201|400|401|403|404|422|500|502|503)\b/;
    const tokenRegex =
      /(access[_ -]?token|token)[":= ]+([A-Za-z0-9._-]{10,})/i;
    const msisdnRegex = /(996\d{9}|\b\d{9,12}\b)/g;
    const userIdRegex = /(user[_ -]?id|userId)[":= ]+([A-Za-z0-9_-]+)/i;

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
      if (endpointMatches) {
        endpointMatches.forEach((item) => endpoints.add(item));
      }

      const requestIdMatch = line.match(requestIdRegex);
      if (requestIdMatch?.[2]) {
        requestIds.add(requestIdMatch[2]);
      }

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
      if (tokenMatch?.[2]) {
        accessTokens.add(tokenMatch[2]);
      }

      const msisdnMatches = line.match(msisdnRegex);
      if (msisdnMatches) {
        msisdnMatches.forEach((item) => {
          if (item.length >= 9) msisdnList.add(item);
        });
      }

      const userIdMatch = line.match(userIdRegex);
      if (userIdMatch?.[2]) {
        userIds.add(userIdMatch[2]);
      }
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
    };
  }, [logs]);

  return (
    <div style={{ padding: 20, color: "white", background: "#0a0a0a", minHeight: "100vh" }}>
      <h1 style={{ fontSize: 28, marginBottom: 8 }}>QA Log Analyzer 🔥</h1>

      <textarea
        style={{
          width: "100%",
          height: 220,
          padding: 12,
          color: "white",
          background: "#111",
          border: "1px solid #333",
          borderRadius: 8,
          marginBottom: 20,
        }}
        placeholder="Вставь сюда лог..."
        value={logs}
        onChange={(e) => setLogs(e.target.value)}
      />

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: 16 }}>
        {Object.entries(parsed).map(([key, items]) => (
          <div key={key} style={{ background: "#111", padding: 10, borderRadius: 8 }}>
            <b>{key}</b>
            {items.length === 0 ? (
              <div style={{ color: "#666" }}>empty</div>
            ) : (
              items.map((item, i) => <div key={i}>{item}</div>)
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
