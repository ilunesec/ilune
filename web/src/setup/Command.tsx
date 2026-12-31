import { CopyButton } from "@/identity/parts";

/** A command or a file to copy. */
export function Command({ text }: { text: string }) {
  return (
    <div className="code">
      <pre>{text}</pre>
      <CopyButton value={text} />
    </div>
  );
}
