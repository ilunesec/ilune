import "@/styles/fonts.css";
import "@/styles/tokens.css";
import "@/styles/base.css";
import "@/styles/shell.css";
import "@/styles/identities.css";
import "@/styles/identity.css";
import "@/styles/sources.css";
import "@/styles/scans.css";
import "@/styles/access.css";
import "@/styles/reports.css";
import "@/styles/overview.css";
import "@/styles/settings.css";

import { QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { RouterProvider, createBrowserRouter } from "react-router";

import { createQueryClient } from "@/app/queryClient";
import { routes } from "@/app/routes";

const root = document.getElementById("root");
if (root === null) throw new Error("index.html has no #root element");

createRoot(root).render(
  <StrictMode>
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={createBrowserRouter(routes)} />
    </QueryClientProvider>
  </StrictMode>,
);
