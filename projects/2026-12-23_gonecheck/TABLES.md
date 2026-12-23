# How gonecheck reads tables

This page belongs to the options `--inventory`, `--list` and `--logins`. The
[README](README.md) says how to use them.

A table is CSV separated by commas, semicolons, tabs or vertical bars, or JSON:
a list of objects, or one object that holds exactly one such list. Each object
is one row. A list inside an object is searched, but its items are no rows of
their own.

These are refused:

- a table without any column that could name a thing, and a file for `--logins`
  without a `name` or `account` column
- a page of a longer JSON list, as far as a field beside the list shows it, and
  a file with a second list of objects further down
- a web page, a JSON file with an `error` beside the list, and a table with a
  column such as "Error" or "Message" and none that names a thing

## Headers

Headers are compared by letters and digits only, so `IP Address`, `ip_address`
and `ipAddress` are the same. In a live row every column is searched for the
retired names, whatever it is called; only a remark or an owner is history, and
the report lists it as not counted.

| Role | Headers it knows |
|---|---|
| `name` | name, hostname, host, fqdn, dns name, server, server name, asset, asset name, device, device name, system, system name, computer, computer name, machine, machine name, node, node name, instance, instance name, vm, vm name, ci name, alias, aliases |
| `address` | ip, ips, ip address, ip addresses, ipv4, ipv6, ipv4 address, ipv6 address, address, primary ip, primary ip4, primary ip6, private ip, public ip, management ip |
| `account` | user, username, user id, login, login name, account, account name, principal, principal name, sam account name, user principal name, email |
| `status` | status, state, lifecycle, lifecycle status, lifecycle state, lifecycle stage, install status, operational status, asset status, account status, power state |
| `enabled` | enabled, active, is enabled, is active, account enabled |
| `disabled` | disabled, inactive, locked, suspended, is disabled, account disabled |
| `owner` | owner, owned by, asset owner, technical owner, business owner, responsible, team, support group, managed by |
| `expires` | expires, expiry, expiration, expiry date, expiration date, expires on, valid to, valid until, not after, end date |
| `remark` | note, notes, comment, comments, remark, remarks, history, reason, replaces, replaced by, former name, previous name, old name, migrated from |
| `fact` | site, location, city, country, region, zone, availability zone, rack, room, building, floor, datacenter, datacentre, environment, env, os, operating system, os name, os version, version, firmware, model, manufacturer, vendor, supplier, serial, serial number, asset tag, inventory number, uuid, guid, key, type, asset type, device type, category, class, department, cost center, cost centre, cpu, cpus, cores, ram, memory, disk, size, port, ports, protocol, mac, mac address, architecture, priority, criticality, created, updated, modified |

A header that ends in "date" or "time" counts as a `fact` too. `--column` takes
every role but `fact`, and one more: `other`, for a column that is searched but
holds no name of the row itself.

## Status words

| State | Status words it knows |
|---|---|
| `live` | active, live, enabled, running, production, in use, in production, in service, operational, online, up, on, powered on, poweredon, maintenance, ok, ready, deployed, installed, valid, current, issued, decommissioning, retiring, to be retired, to be decommissioned, pending retirement, pending disposal, phasing out |
| `off` | disabled, inactive, suspended, stopped, paused, locked, offline, powered off, poweredoff, shut down, shutdown, shut off, off, parked, on hold, standby, dormant, blocked, not in use, non operational, not operational |
| `retired` | retired, decommissioned, decommed, disposed, disposed of, removed, deleted, terminated, ended, closed, destroyed, scrapped, withdrawn, revoked, expired |

## Rules for reading

- `--column status=Phase` reads the column "Phase" as a status, and
  `--status-word retired=Mothballed` teaches a status word. A header that no
  table has, and a header or word with two meanings, is an error.
- A retired row of an inventory may have another name in a column with none of
  these headers. If a cell there looks like a host name, a machine, an account or
  an address, and is not known as a name of the row, the column is reported
  (GONE-010) with the options that settle it: `--column name=HEADER` or
  `--column other=HEADER`. In a `fact` column only a full host name or an address
  is reported. The same goes for a retired row in a `--list` file that names what
  you are looking for.
- "Host", "Server", "System", "Device" and "Node" are names, unless the table
  also has a column such as "Name" or "Hostname". Then they usually say where a
  thing runs, and are treated like an unknown header.
- A status word that is not known counts as in use. In an inventory it is also
  reported (GONE-010), because the row might be retired, and so is a row
  without any status.
- If a row has several status columns, one that says live wins, and the finding
  says that they contradict each other. "Retired" beside "Stopped" or
  "Active: no" is simply retired. An unknown word beside "Retired" is reported
  (GONE-010).
- A row is over once its expiry day lies before `--today`, unless its status
  says live: an end date is often the end of a lease or a warranty. A later
  day, a value that is no YYYY-MM-DD date, or a missing `--today` leaves it in
  use.
- The names of a retired row come from its `name` and `address` columns.
  Several names in a cell are separated by commas, semicolons, `|` or line
  breaks. A text with blanks or with other signs, such as
  `old-crm.example.com (CRM)` or `OLD-CRM$`, cannot be searched for, and
  neither can a name of fewer than three characters. All of these are listed
  under `not searched for`. The row is also reported (GONE-010) if it has no
  other name, or if a host name may be in the text. "CRM server Berlin" is
  taken for a description.
- Columns such as "User" or "Login" are searched, but are no names of a retired
  row, because in an asset list they usually hold people. In a `--logins` table
  they name the account.
- Rows of an inventory that are switched off but not retired are not checked.
  The report counts them. `--status-word retired=Parked` would include them.
