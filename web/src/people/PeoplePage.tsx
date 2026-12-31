import { useState } from "react";
import { Link, NavLink } from "react-router";

import { plural } from "@/identities/format";
import { useHealth, useIntegrations } from "@/identities/queries";
import { accountUnreadReason, isAccountUnread } from "@/identity/checksNotRun";
import { CoverageNote } from "@/overview/CoverageNote";
import { type Person, usePeople } from "@/people/queries";
import { useDocumentTitle } from "@/screens/Screen";
import { SearchIcon, SeverityMark } from "@/shell/icons";

/** GET /people returns at most this many. The page says so when it reaches the limit. */
const PEOPLE_LIMIT = 200;

export const personPath = (key: string) => `/identities/people/${encodeURIComponent(key)}`;

export function initials(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  const first = words[0]?.[0] ?? "?";
  const last = words.length > 1 ? (words.at(-1)?.[0] ?? "") : "";
  return (first + last).toUpperCase();
}

export function AccountState({ person }: { person: Pick<Person, "key" | "account_state"> }) {
  if (isAccountUnread(person)) return <span className="nm">Unknown</span>;
  const state = person.account_state;
  if (state === "disabled" || state === "deleted") {
    return (
      <span className="sev high">
        <SeverityMark severity="high" className="mark high" />
        Account {state}
      </span>
    );
  }
  return <span>{state === "enabled" ? "Enabled" : <span className="nm">Not recorded</span>}</span>;
}

function PersonRow({ person }: { person: Person }) {
  const { owns } = person;
  return (
    <tr>
      <th scope="row" className="rowhead">
        <Link className="plink person" to={personPath(person.key)}>
          <span className="av" aria-hidden="true">
            {initials(person.display_name)}
          </span>
          <strong>{person.display_name}</strong>
        </Link>
        <span className="sub">{person.contact}</span>
      </th>
      <td>
        <AccountState person={person} />
      </td>
      <td className="r">{owns.identities}</td>
      <td className="r">{owns.sole}</td>
      <td>
        {owns.high > 0 ? <span className="owner-bad">{owns.high} high</span> : null}
        {owns.high > 0 && owns.medium > 0 ? ", " : null}
        {owns.medium > 0 ? <span className="owner-warn">{owns.medium} medium</span> : null}
        {owns.high + owns.medium === 0 ? <span className="dim">None</span> : null}
      </td>
      <td className="r">{owns.privileged}</td>
    </tr>
  );
}

function UnreadAccountsNote({ people }: { people: Person[] }) {
  if (!people.some(isAccountUnread)) return null;
  return <p className="nogap">Unknown: {accountUnreadReason("the account", "To see this")}</p>;
}

/** The people whom sources name as owners. Those whose account is gone come first. */
export function PeoplePage() {
  useDocumentTitle("People");
  const [q, setQ] = useState("");
  const people = usePeople(q);
  const health = useHealth();
  const integrations = useIntegrations();
  const list = people.data ?? [];
  return (
    <div className="page people">
      <nav className="subtabs" aria-label="Identities or people">
        <NavLink to="/identities" end>
          Identities
        </NavLink>
        <NavLink to="/identities/people">People</NavLink>
      </nav>
      <p className="tab-what">
        The people your sources name as owners. Select a person to see what they own and what it can
        reach. People whose accounts are disabled or deleted come first: what they own needs a new
        owner.
      </p>
      <CoverageNote health={health} integrations={integrations} />
      <label className="search">
        <SearchIcon />
        <input
          type="search"
          placeholder="Search by name or email"
          aria-label="Search people"
          value={q}
          maxLength={200}
          onChange={(event) => setQ(event.currentTarget.value)}
        />
      </label>
      {people.isError ? (
        <p className="problem" role="alert">
          Ilune could not load the people: {people.error.message} Try again in a moment.
        </p>
      ) : (
        <div className="dt-wrap">
          <table className="dt">
            <thead>
              <tr>
                <th className="caps">Person</th>
                <th className="caps">Account</th>
                <th className="caps r">Owns</th>
                <th className="caps r">Owns alone</th>
                <th className="caps">Identities with findings (high, medium)</th>
                <th className="caps r">With privileged access</th>
              </tr>
            </thead>
            <tbody>
              {list.map((person) => (
                <PersonRow key={person.key} person={person} />
              ))}
            </tbody>
          </table>
          <UnreadAccountsNote people={list} />
          {list.length === 0 && !people.isPending ? (
            <p className="nogap">
              {q.trim() === ""
                ? "No source names an owner yet. Owners appear here once a scan records them."
                : "Nobody matches that search."}
            </p>
          ) : null}
          {list.length > 0 ? (
            <p className="nogap">
              {list.length >= PEOPLE_LIMIT
                ? `Showing the first ${PEOPLE_LIMIT} people. Search to find someone else.`
                : plural(list.length, "person", "people")}
            </p>
          ) : null}
        </div>
      )}
    </div>
  );
}
