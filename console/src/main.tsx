import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { applyTheme, resolveInitialTheme } from "./theme";
import { RedTeam } from "./RedTeam";

import "./standalone.css";
import "./patchmanagement.css";
import "./redteam/redteam-pages.css";
import "./redteam/redteam.css";

applyTheme(resolveInitialTheme());

const queryClient = new QueryClient();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <RedTeam />
    </QueryClientProvider>
  </StrictMode>,
);
