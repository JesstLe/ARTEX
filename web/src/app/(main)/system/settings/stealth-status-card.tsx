"use client";

import { useQuery } from "@tanstack/react-query";
import { ShieldCheckIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";

// Read-only summary of the effective stealth-layer configuration of the panel
// process (no secret values, UA strings or proxy addresses are shown).
export function StealthStatusCard() {
  const q = useQuery({ queryKey: queryKeys.stealthStatus(), queryFn: api.stealthStatus });
  const s = q.data;
  const yes = (v: boolean | undefined) => (v ? t("On") : t("Off"));
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-primary" /> {t("Stealth layer status")}
        </CardTitle>
        <CardDescription>
          {t(
            "Effective stealth configuration (no secrets shown). Reads the running process environment and the noise profile.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-2 text-sm">
        {q.isLoading && <p className="text-muted-foreground text-xs">{t("Loading…")}</p>}
        {q.isError && <p className="text-destructive text-xs">{String((q.error as Error)?.message ?? q.error)}</p>}
        {s && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-muted-foreground">{t("Noise profile")}:</span>
              <Badge variant="secondary">
                {s.noise_profile} ({s.noise_rps} req/s)
              </Badge>
              <span className="text-muted-foreground">{t("TLS profile")}:</span>
              <Badge variant={s.tls_profile_active ? "default" : "outline"}>
                {s.tls_profile_active ? s.tls_profile : t("Off")}
              </Badge>
              <span className="text-muted-foreground">{t("Browser stealth")}:</span>
              <Badge variant={s.browser_stealth ? "default" : "outline"}>{yes(s.browser_stealth)}</Badge>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-muted-foreground">{t("UA pool size")}:</span>
              <Badge variant="outline">
                {s.ua_pool_size}
                {s.single_ua_set ? " +1" : ""}
              </Badge>
              <span className="text-muted-foreground">{t("Default header names")}:</span>
              <span className="font-mono text-xs">
                {s.default_header_names.length ? s.default_header_names.join(", ") : t("None")}
              </span>
              <span className="text-muted-foreground">{t("Global proxy entries")}:</span>
              <Badge variant="outline">{s.global_proxy_entries}</Badge>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
