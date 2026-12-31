import type { components } from "@/api/schema";
import { PERMISSION_NOTES, areaList } from "@/sources/vocabulary";

type Integration = components["schemas"]["Integration"];

interface Permission {
  name: string;
  /** Required if any area that needs it is. */
  required: boolean;
  areas: string[];
}

/** Each permission that the integration's areas list, once, the required ones first. */
function permissionsOf(integration: Integration): Permission[] {
  const found = new Map<string, Permission>();
  for (const unit of integration.units) {
    for (const name of unit.permissions) {
      const permission = found.get(name) ?? { name, required: false, areas: [] };
      permission.required ||= unit.required;
      permission.areas.push(unit.id);
      found.set(name, permission);
    }
  }
  return [...found.values()].toSorted((a, b) => Number(b.required) - Number(a.required));
}

export function PermissionTable({ integration }: { integration: Integration }) {
  return (
    <div className="dt-wrap">
      <table className="dt needs">
        <thead>
          <tr>
            <th className="caps">Permission</th>
            <th className="caps">Used for</th>
            <th className="caps">Need</th>
          </tr>
        </thead>
        <tbody>
          {permissionsOf(integration).map((permission) => (
            <tr key={permission.name}>
              <td>
                <code>{permission.name}</code>
              </td>
              <td>
                {[areaList(integration.id, permission.areas), PERMISSION_NOTES[permission.name]]
                  .filter(Boolean)
                  .join(". ")}
              </td>
              <td>{permission.required ? "Required" : "Optional"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
