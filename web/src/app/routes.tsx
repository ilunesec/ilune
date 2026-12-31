import type { RouteObject } from "react-router";

import { Boot } from "@/app/Boot";
import { Gate } from "@/app/Gate";
import { AccessPage } from "@/access/AccessPage";
import { NotFoundPage } from "@/pages/Pages";
import { OverviewPage } from "@/overview/OverviewPage";
import { IdentitiesPage } from "@/identities/IdentitiesPage";
import { IdentityPage } from "@/identity/IdentityPage";
import { PeoplePage } from "@/people/PeoplePage";
import { PersonPage } from "@/people/PersonPage";
import { ReportsPage } from "@/reports/ReportsPage";
import { RunPage } from "@/scans/RunPage";
import { ScannerPage } from "@/scans/ScannerPage";
import { Callback } from "@/screens/Callback";
import { PageCrash, ScreenCrash } from "@/screens/Crash";
import { SignedOut } from "@/screens/SignedOut";
import { SettingsPage } from "@/settings/SettingsPage";
import { Shell } from "@/shell/Shell";
import { ConnectPage } from "@/setup/ConnectPage";
import { DetailsPage } from "@/setup/DetailsPage";
import { SelectSource } from "@/setup/SelectSource";
import { AddSource } from "@/sources/AddSource";
import { Hub } from "@/sources/Hub";
import { SourcePage } from "@/sources/SourcePage";

/** All routes. They render inside Boot, which provides the services they use. */
export const appRoutes: RouteObject[] = [
  { path: "/auth/callback", element: <Callback /> },
  { path: "/signed-out", element: <SignedOut /> },
  {
    element: <Gate />,
    children: [
      {
        element: <Shell />,
        children: [
          {
            // Inside Shell, so that a page that crashes leaves the navigation in place.
            errorElement: <PageCrash />,
            children: [
              { index: true, element: <OverviewPage /> },
              { path: "identities", element: <IdentitiesPage /> },
              { path: "identities/people", element: <PeoplePage /> },
              { path: "identities/people/:key", element: <PersonPage /> },
              { path: "identities/:id", element: <IdentityPage /> },
              { path: "scans", element: <Hub tab="scanners" /> },
              { path: "scanners/:id", element: <ScannerPage /> },
              { path: "sources", element: <Hub tab="sources" /> },
              { path: "sources/new", element: <SelectSource /> },
              { path: "sources/new/entra", element: <DetailsPage /> },
              { path: "sources/new/:integration", element: <AddSource /> },
              { path: "sources/:id", element: <SourcePage /> },
              { path: "sources/:id/connect", element: <ConnectPage /> },
              { path: "history", element: <Hub tab="history" /> },
              { path: "runs/:id", element: <RunPage /> },
              { path: "reports", element: <ReportsPage /> },
              { path: "access", element: <AccessPage /> },
              { path: "access/users", element: <AccessPage tab="users" /> },
              { path: "access/sign-in", element: <AccessPage tab="sign-in" /> },
              { path: "access/tokens", element: <AccessPage tab="tokens" /> },
              { path: "access/audit", element: <AccessPage tab="audit" /> },
              { path: "settings", element: <SettingsPage /> },
              { path: "*", element: <NotFoundPage /> },
            ],
          },
        ],
      },
    ],
  },
];

export const routes: RouteObject[] = [
  { element: <Boot />, errorElement: <ScreenCrash />, children: appRoutes },
];
