# Automatic extra server

One switch and one server type for peaks. When the main server is almost full, the manager starts one extra On-Demand server. When that server is empty again, the manager ends it.

It is off by default. The setup stack has the parts for it only when the release pins have `"extra_server": true`. Even then nothing starts before the owner approves a server type and a budget.

## Setup

- The approved Terraform plan of the setup also prepares a place for the extra server: one network interface, a launch template for each server type, and the address `extra.` in front of the main address with its own certificate. None of these run a server.
- When the main server was checked, the gate saves this place in `extra-server.json`. From then on `status` offers the server types. Before that, `status` offers none and a demand gets `not_available`.
- The prices come from `early-stack-prices.json` of the installed release: the server per hour, and its two disks. A type without a price there is not offered.
- If the main server, the network or a launch template changes later, `status` shows `setup_changed` and nothing starts until the owner approves again. New prices alone do not cause this.
- An extra server needs a public address of at most 58 characters. A setup without one works as before and offers no extra server.

## What the owner approves

The manager builds a plan from the parts and prices installed on it. The plan names the server type and its launch template, the monthly budget, the maximum lifetime and the one network interface. The owner signs exactly those bytes with a passkey. The challenge is SHA-256 over the format name, one LF and the plan. `fixtures/automatic-capacity-plan.json` has an example for both sides.

One approval covers every start and every end of an extra server for 90 days, within its limits. It never covers the main server, a Terraform change or a removal by hand. A new type, a higher budget or a longer lifetime needs a new approval. Prices are fixed in the approved plan and do not end it early.

| Limit | Range | Default |
| --- | --- | --- |
| Monthly budget | at least the cost of 2 hours | none, the owner chooses |
| Maximum lifetime | 2 to 72 hours | 24 hours |

`status` lists the server types, with the main server's processor type first. `prepare` also answers `longest_lease_seconds`: the maximum lifetime less the time to start and the time to empty. With 24 hours that is 23.5 hours. A sandbox that asks for a longer lease belongs on the main server.

## Budget

A demand reserves the cost of the whole lifetime before anything starts. If the budget does not pay for all of it, the server gets a shorter lifetime, in steps of 30 minutes and never under 2 hours. Otherwise the answer is `budget_reached`. The cost is split at the end of a UTC month. When the server is gone, the real time replaces the reservation.

The budget covers the server and its disks at the prices in the plan. It does not cover traffic, and it is not a limit in AWS. A server that is still there after its lifetime keeps adding to the cost shown.

## Steps

| Phase | Meaning | Next |
| --- | --- | --- |
| `reserved` | The cost and the exact launch request are saved. | `launching`, or `ended` if the slot is in use or the switch is off |
| `launching` | AWS was asked. The answer may be unknown. | `starting`, or `ended` if AWS refused |
| `starting` | The server exists and is being enrolled. | `ready`, or `terminating` after 20 minutes |
| `ready` | It may take sandboxes once the Console calls `opening`. | `open`, or `terminating` after 30 unused minutes |
| `open` | It may hold sandboxes. | `terminating`, only with a receipt or when it is already gone in AWS |
| `terminating` | It ends. Nothing can take this back. | `ended` when the server and its disks are gone |

Each step is saved before its effect. After a crash the manager looks for the server by its launch token and tags, and continues. It repeats a launch only with the same request and token, and only for 10 minutes. A server that AWS does not list counts as gone after 15 minutes.

The manager also looks at the slot every 5 minutes, and before each launch, whether or not an extra server is running. A server of an earlier launch that turns up late gets its record and its cost back. If it was never opened it ends. If it was, it is open again and needs a receipt like any other. A server that the manager did not start is never ended. `status` lists it under `unknown_servers`, and nothing new starts until it is gone.

After a start that failed, the next one waits 5 minutes, then 10, up to 6 hours. A new approval clears the wait.

## In AWS

The setup stack creates one more role for this, `Extra`, only when the release pins have `"extra_server": true`. The manager's own server role may assume it. No access key exists. Terraform and the other tools cannot ask for it.

With this role the manager can list servers and disks, read the price list, start a server and end one.

- A start must use a launch template and the network interface that carry this setup's tags. AWS lets one server at a time use that interface, so a second one cannot start.
- The image and key can only come from the template. The subnet and security group must carry this setup's tag. The server must be On-Demand, of a type that this release offers, with an encrypted disk. The role allows every offered type and not only the approved one, because the owner can choose another one later without a stack update.
- The startup script is protected by the manager, not by AWS. The manager refuses every launch that changes more than the template's tags, but AWS has no permission for this. Somebody who takes over the manager could still start an extra server with another startup script.
- Tags can be set only while the server is created.
- Only a server with this setup's tags can be ended. The role cannot tell an extra server that is empty from one that is not. The receipt check in the manager does that.

Before a start the manager reads today's On-Demand price of the server type. A start that did not happen is `ended` with one of these reasons, and costs nothing:

| Reason | Meaning |
| --- | --- |
| `price_higher` | AWS asks more than the approved price. A new approval takes over the new price. |
| `price_unknown` | The price could not be read. |
| `no_capacity` | AWS has no free server of this type in the zone. |
| `not_offered` | AWS does not offer this type or setting in the zone. |
| `quota_reached` | The AWS account's limit for running servers is reached. |
| `not_allowed` | The AWS account or its rules refused the start. |
| `slot_in_use` | Another server uses the network interface. |
| `refused_by_aws` | AWS refused the request for another reason. |

Any other answer, or none, leaves open whether a server started. The manager then looks for it as described under [Steps](#steps).

## Enrollment

The extra server gets its certificate, activation and signing data the same way as the main server. Differences:

- It has its own ID, the setup's name with `-x` and 8 characters of the attempt. An ID is never used again.
- The approved extra-server plan stands in for the Terraform operation: the Console gets the attempt as `operation_id` and the plan's SHA-256 as `manifest_sha256`.
- It takes the main server's reviewed trust document, with its own ID, address and sandbox count.
- At the end the manager reads the public key that this server signs its receipts with, and saves it with the attempt.

An enrollment that stops halfway continues after a restart. After 20 minutes without success the server ends.

## Removing the setup

A removal is refused while the switch is on or an extra server is still there. Turn the switch off, wait until the server has ended and prepare the removal again. An approved removal turns the switch off once more itself, so nothing can start in between.

## Ending a server

1. The Console closes the server and retires it with the runtime's own signed orders.
2. It asks this manager for a `challenge`, a one-time value.
3. It asks the server for an inventory receipt with that value and sends the receipt here with `retire`, unchanged.

The manager checks the signature with the key from the server's enrollment, that the receipt is at most 60 seconds old and has the newest value, and that the server is `retiring` and `empty` with no blockers. `closed` is not enough, because a closed server can open again.

Without such a receipt the server stays, also when the switch is off or its time is over. `status` then shows its phase, cost and `overdue`. A server that was never opened ends without a receipt, because `opening` is saved before it may take its first sandbox.

### The owner ends it

A server that keeps unsaved work, or no longer answers, stays and keeps costing money until it is empty or the owner ends it. This is the only way to end an opened server without an empty receipt:

1. The Console lists what would be lost and asks for `prepare_end` with the number of sandboxes, the SHA-256 of that list and whether the server answered. If it did, the request carries the server's signed inventory for a fresh `challenge`.
2. The manager returns the exact bytes. They name this one server and the text to type, and are valid for 10 minutes. A newer request replaces an older one.
3. The owner types the text and signs with a passkey. The challenge is SHA-256 over `paperplanes.automatic-capacity.end.v1`, one LF and those bytes.
4. The Console sends both with `end`. The manager checks the passkey, saves the signed request with the server's record and ends the server. The reason is `ended_by_owner`.

A server that holds a sandbox protected with `ppr.ignore` is never ended this way. The manager checks the signed inventory itself, saves the result and refuses until a newer inventory shows none, also when the server is silent. It looks at the saved result once more right before it ends the server. The manager cannot reach the server, so if it never saw an inventory it cannot know. The signed bytes then say `"server_answered":false`, and the Console warns the owner that protected sandboxes would be lost too.

It works while the switch is off, after the approval has expired and without any answer from the server. A server on its way out still has to be gone in AWS with all of its disks before the slot is free.

## Requests

The root service answers the `automatic.capacity.v1` controller operation on a local socket. It reads `/etc/pilot/automatic-capacity.json`.

| Action | Fields |
| --- | --- |
| `status` | none |
| `prepare` | `instance_type`, `lifetime_seconds`, `monthly_micros` |
| `approve` | `exact`, `assertion` |
| `disable` | `revision`, `epoch` |
| `demand` | `demand_id`, `epoch` |
| `opening`, `challenge` | `server`, `epoch` |
| `retire` | `server`, `receipt`, `epoch` |
| `prepare_end` | `server`, `losses` (`sandboxes`, `sha256`, `server_answered`), `inventory` (or `null`), `epoch` |
| `end` | `exact`, `assertion`, `epoch` |

`demand` can be repeated with the same `demand_id` and never starts a second server. A normal reason not to start comes back as `declined`: `off`, `approval_expired`, `setup_changed`, `budget_reached`, `slot_in_use`, `waiting_after_failure` or `not_available`.

The journal is one SQLite file on the manager's encrypted disk. The setup creates it once. A manager that cannot find its journal stops, and never makes a new one. If the clock jumps back more than 5 minutes, the switch goes off and needs a new approval.
