# Runtime API contract

[runtime-api-v0.yaml](runtime-api-v0.yaml) is copied from the Paperplanes runtime's `contracts/runtime-api/v0/openapi.yaml` at commit `a8f82bff72cde39ed0ecba5dce025278892cac55`. The runtime repository owns the contract. Update this copy together with changes to the HTTP adapter when Pilot adopts a new contract revision. The runtime-client test checks the SHA-256 of the pinned bytes.

The hosted v1 [schema](runtime-hosted-v1.schema.json) and [traces](runtime-hosted-v1.conformance.json) are copied byte for byte from the runtime commit in [runtime-pin.json](../pilot-protocol/v1/runtime-pin.json). The v1 validation test checks both SHA-256 digests and uses the pinned shapes for lifecycle forwarding.

The elastic server [schema](runtime-elastic-v1.schema.json) is copied from the runtime's `contracts/runtime-api/hosted-elastic-v1/schema.json` at commit `f348318a202ab05064f5fa7482d0bc3fd25a560f`, with an added `$id`. Pilot uses its `Request`, `Outcome`, `Status`, `InventoryRequest` and `Inventory` shapes.
