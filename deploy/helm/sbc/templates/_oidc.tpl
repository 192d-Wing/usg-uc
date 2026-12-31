{{/*
  An OIDC issuer value, or a render failure unless it is an https URL with a
  host and without user information, query or fragment. Same rule as
  proto_jwt::check_issuer, which the services apply at startup. Empty (OIDC
  off) stays empty. The message names the value's key, not its content.
  NIST 800-53 Rev5: SC-8, CM-6
  Call: include "sbc.oidcIssuer" (dict "key" "<values path>" "value" <issuer>)
*/}}
{{- define "sbc.oidcIssuer" -}}
{{- $issuer := toString (.value | default "") -}}
{{- if and $issuer (not (regexMatch `^(?i:https)://[^/?#@:\\\s][^/?#@\\\s]*(/[^?#\\\s]*)?$` $issuer)) -}}
{{- fail (printf "%s must be an https:// URL with a host and without user information, query or fragment" .key) -}}
{{- end -}}
{{- $issuer -}}
{{- end -}}
