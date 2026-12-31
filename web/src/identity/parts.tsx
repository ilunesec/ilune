import { type ReactNode, useState } from "react";

import type { Severity } from "@/identities/vocabulary";
import { SeverityMark } from "@/shell/icons";

/** A labelled band of the overview, label on the left. */
export function Section(props: { title: string; children: ReactNode }) {
  return (
    <section className="osec" aria-label={props.title}>
      <h2>{props.title}</h2>
      <div>{props.children}</div>
    </section>
  );
}

export function Row(props: { label: ReactNode; children: ReactNode }) {
  return (
    <div className="kv">
      <span>{props.label}</span>
      <span>{props.children}</span>
    </div>
  );
}

export function Card(props: {
  icon: ReactNode;
  value: ReactNode;
  label: string;
  tone?: "hi" | "me" | "ok" | undefined;
  /** Says why the value is unknown. */
  note?: ReactNode;
}) {
  return (
    <div className="ocard">
      <span className="oic">{props.icon}</span>
      <span className={props.tone === undefined ? "ov" : `ov ${props.tone}`}>{props.value}</span>
      <span className="ol">{props.label}</span>
      {props.note === undefined ? null : <span className="onote">{props.note}</span>}
    </div>
  );
}

const SEVERITY_WORD: Record<Severity, string> = { high: "High", medium: "Medium", low: "Low" };

/** A severity shows as a mark and a word, so colour is not the only cue. */
export function SeverityLabel({ severity }: { severity: Severity }) {
  return (
    <span className={`sev ${severity}`}>
      <SeverityMark severity={severity} className={`mark ${severity}`} />
      {SEVERITY_WORD[severity]}
    </span>
  );
}

/** Copies a value. If the browser refuses, it asks the reader to select and copy it. */
export function CopyButton({ value, className = "copy" }: { value: string; className?: string }) {
  const [label, setLabel] = useState("Copy");
  return (
    <button
      type="button"
      className={className}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setLabel("Copied");
        } catch {
          setLabel("Select and copy");
        }
      }}
    >
      {label}
    </button>
  );
}
