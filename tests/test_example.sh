#!/bin/sh
# Runs the spec's Appendix A example against out/bin/licence-verify (after sh build.sh).
set -eu
t=$(mktemp -d)
printf '%s' '{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"rfc8032-test1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}' > "$t/keys.json"
printf '%s' 'eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoicmZjODAzMi10ZXN0MSIsInR5cCI6ImxpY2VuY2UrandzIn0.eyJkZXYiOiJkZXZpY2UtMDAwMSIsImVudCI6W3siZXhwIjoxNzY3ODMwNDAwLCJuYW1lIjoiYmV0YS1zeW5jIiwibmJmIjoxNzY3MjI1NjAwfSx7Im5hbWUiOiJleHBvcnQtcGRmIn1dLCJleHAiOjE3Njk5MDQwMDAsImxpZCI6IjM1bWdiWjVHZmJPdmNfSmJGVW5kcFdEbWx3Q3BvaDF4bFdwOU1vZENtdDAiLCJuYmYiOjE3NjcyMjU2MDAsInYiOjF9.IailDh78OE1XqlMLTA7FCqvQ-aknsV1_3TJMlqWYp9f2NCb7R00If3GjXtaE8aIepPO8hxQxZoDMWHqXq0DNBQ' > "$t/lic"
out/bin/licence-verify --file "$t/lic" --keys "$t/keys.json" --device-id device-0001 --now 1767830400 --state "$t/st.json" | grep -q '"active": \["export-pdf"\]'
echo ok
