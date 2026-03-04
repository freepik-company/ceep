# Builds the "compat" variant of the Wasm Image Specification so Istio can
# pull the plugin directly as an OCI image via the WasmPlugin url field.
# Ref: https://github.com/solo-io/wasm/blob/master/spec/spec-compat.md
FROM scratch

ARG WASM_BINARY_PATH
COPY ${WASM_BINARY_PATH} ./plugin.wasm
