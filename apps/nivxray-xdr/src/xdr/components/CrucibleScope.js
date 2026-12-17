import { createContext } from "react";

// Null until XdrScopeNavigator receives an authoritative, single-customer scope.
export const CrucibleScope = createContext(null);
