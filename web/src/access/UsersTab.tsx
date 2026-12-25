import { useMemo, useState } from "react";

import { useMe } from "@/access/access";
import { byActor, personKey } from "@/access/actors";
import { CreateLocalAccount } from "@/access/CreateLocalAccount";
import { PendingPerson } from "@/access/PendingPerson";
import { type User, USER_LIMIT, useUsers } from "@/access/queries";
import { PasswordPanel } from "@/access/UserPanels";
import { UserRow } from "@/access/UserRow";
import { plural } from "@/identities/format";
import { RefreshButton, RefreshProblem, isStale } from "@/sources/parts";

function isPending(user: User): boolean {
  return user.role === undefined && user.disabled_at === undefined;
}

function Pending({ users }: { users: User[] }) {
  if (users.length === 0) return null;
  return (
    <section className="block" aria-labelledby="pending-h">
      <h2 id="pending-h">
        Waiting for a role <span className="count">{users.length}</span>
      </h2>
      <p className="muted">
        These people signed in but can see nothing until you give them a role.
      </p>
      {users.map((user) => (
        <PendingPerson key={personKey(user)} user={user} />
      ))}
    </section>
  );
}

function PeopleTable(props: {
  users: User[];
  all: User[];
  onResetPassword: ((user: User) => void) | undefined;
}) {
  const { users, all, onResetPassword } = props;
  const people = useMemo(() => byActor(all), [all]);
  if (users.length === 0) return <p className="note">No one in this list has a role.</p>;
  return (
    <div className="dt-wrap">
      <table className="dt users">
        <thead>
          <tr>
            <th className="caps">Name</th>
            <th className="caps">Signs in with</th>
            <th className="caps">Second factor</th>
            <th className="caps">Role</th>
            <th className="caps">Last seen</th>
            <th className="caps">Role given by</th>
            <th>
              <span className="visually-hidden">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {users.map((user) => (
            <UserRow
              key={personKey(user)}
              user={user}
              people={people}
              onResetPassword={
                onResetPassword === undefined ? undefined : () => onResetPassword(user)
              }
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function People({ users }: { users: User[] }) {
  const me = useMe();
  const [resetting, setResetting] = useState<User | undefined>(undefined);
  const listed = users.filter((user) => !isPending(user));
  return (
    <section className="block" aria-labelledby="people-h">
      <h2 id="people-h">People with a role</h2>
      <p className="note">
        Viewers see everything and change nothing. Operators also add sources, start scans and
        assign owners. Administrators also manage users. Lowering someone&apos;s role also revokes
        the tokens they created that act above the new role, scanner tokens included.
      </p>
      {resetting === undefined ? null : (
        <div className="reset-panel">
          <PasswordPanel
            key={personKey(resetting)}
            user={resetting}
            onClose={() => setResetting(undefined)}
          />
        </div>
      )}
      <PeopleTable
        users={listed}
        all={users}
        onResetPassword={resetting === undefined ? setResetting : undefined}
      />
      <p className="muted fineprint">
        Disabling a local account removes its role, locks its password and ends its sign-in
        sessions; its history stays. Resetting the password enables it again. People who sign in
        through a provider are stopped in that provider, or here by deleting them.
        {me.kind === "user" ? " Your own account has no actions here." : null}
      </p>
    </section>
  );
}

/**
 * The Users tab: people waiting for a role, people with a role, and the form to create a local
 * account. `what` is the sentence that explains the tab.
 */
export function UsersTab({ what }: { what: string }) {
  const users = useUsers();
  return (
    <>
      <div className="tab-tools">
        <p className="tab-what">{what}</p>
        <RefreshButton queries={[users]} />
      </div>
      <RefreshProblem stale={isStale(users) ? ["the users"] : []} />
      <UsersBody query={users} />
      <CreateLocalAccount />
    </>
  );
}

function UsersBody({ query }: { query: ReturnType<typeof useUsers> }) {
  if (query.data === undefined) {
    if (query.isError) {
      return (
        <p className="problem" role="alert">
          Ilune could not load the users: {query.error.message} Try again in a moment.
        </p>
      );
    }
    return <p className="nogap">Loading users…</p>;
  }
  const users = query.data;
  return (
    <>
      {users.length >= USER_LIMIT ? (
        <p className="note warn">
          Ilune lists the first {plural(USER_LIMIT, "person", "people")} only. Anyone after them is
          not shown here.
        </p>
      ) : null}
      <Pending users={users.filter(isPending)} />
      <People users={users} />
    </>
  );
}
