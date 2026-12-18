# F9. DoIP vehicle discovery

## What it does
Builds and parses the DoIP vehicle identification messages (ISO 13400) used to
find ECUs and gateways on an automotive Ethernet. A broadcast request draws
vehicle announcements that carry the VIN, logical address, EID and GID.

## Why
On a DoIP network you do not always know the gateway's logical address up front.
Discovery finds it, the same way bus-wide ECU discovery finds CAN responders.

## How it works
- `build_vehicle_id_request()` builds the broadcast request.
- `parse_doip_header(raw)` validates the 8-byte DoIP header and returns the
  payload type and payload.
- `parse_vehicle_announcement(payload)` decodes VIN, logical address, EID, GID,
  the further-action byte, and the optional sync status.
- `discover_vehicles(timeout, host)` sends the UDP broadcast and collects
  announcements. It needs a real network, so it is not run by the test suite.

## Tested
`tests/test_doip.py` builds a request and checks its header, round-trips an
announcement through build and parse, and confirms the header validator rejects
a bad version/inverse pair and a short datagram. The live `discover_vehicles`
path is validated on your bench.
