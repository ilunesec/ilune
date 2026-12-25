import { type ReactNode, useEffect } from "react";

import { TopBar } from "@/shell/TopBar";

/** Sets the browser tab's title for the screen or page on show. */
export function useDocumentTitle(title: string): void {
  useEffect(() => {
    document.title = title === "" ? "Ilune" : `${title} · Ilune`;
  }, [title]);
}

interface ScreenProps {
  title: string;
  lede: ReactNode;
  actions?: ReactNode;
  tools?: ReactNode;
  children?: ReactNode;
}

/** A screen outside the app's pages, with a title block and then its content. */
export function Screen({ title, lede, actions, tools, children }: ScreenProps) {
  useDocumentTitle(title);
  return (
    <>
      <TopBar tools={tools} />
      <main id="main">
        <section className="title-block">
          <div className="title-block-inner">
            <h1>{title}</h1>
            <p className="lede">{lede}</p>
            {actions === undefined ? null : <div className="actions">{actions}</div>}
          </div>
        </section>
        {children === undefined ? null : <div className="page">{children}</div>}
      </main>
    </>
  );
}

/** For a short wait, such as loading settings or going to the sign-in provider. */
export function StatusScreen({ message }: { message: string }) {
  useDocumentTitle("");
  return (
    <>
      <TopBar />
      <output className="status">{message}</output>
    </>
  );
}
