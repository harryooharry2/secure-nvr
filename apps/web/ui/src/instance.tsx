import { ReactNode, createContext, useContext, useEffect, useMemo, useState } from "react";

/** Which dashboard this origin serves (v1.1): one port per Security, NVR, Camera N and Manager N. */
export interface InstanceInfo {
  key: string;
  kind: "console" | "security" | "nvr" | "camera" | "manager";
  index: number;
  instanceId: string | null;
  name: string;
  port: number;
  slot: string | null;
  url?: string;
  demo: { mode: boolean; autofill: boolean; autoLogin: boolean };
}

export interface HeaderStatus {
  label: string;
  value: string;
  text?: string;
}

interface InstanceContextValue {
  instance: InstanceInfo;
  setStatus: (status: HeaderStatus[]) => void;
}

const InstanceContext = createContext<InstanceContextValue | null>(null);

export function InstanceProvider({ instance, setStatus, children }: InstanceContextValue & { children: ReactNode }) {
  const value = useMemo(() => ({ instance, setStatus }), [instance, setStatus]);
  return <InstanceContext.Provider value={value}>{children}</InstanceContext.Provider>;
}

export function useInstance(): InstanceInfo {
  const value = useContext(InstanceContext);
  if (!value) throw new Error("InstanceProvider missing");
  return value.instance;
}

/** True on a per-instance dashboard (not the combined 8443 console). */
export function useIsInstanceDashboard(): boolean {
  return useInstance().kind !== "console";
}

/** Publishes the page's key states into the header next to the dashboard identity. */
export function useHeaderStatus(status: HeaderStatus[]): void {
  const value = useContext(InstanceContext);
  const serialized = JSON.stringify(status);
  useEffect(() => {
    value?.setStatus(JSON.parse(serialized) as HeaderStatus[]);
  }, [serialized, value]);
  useEffect(() => () => value?.setStatus([]), [value]);
}

export function useStatusState() {
  return useState<HeaderStatus[]>([]);
}
