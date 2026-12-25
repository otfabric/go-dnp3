# DNP3 protocol introduction

For readers who do not know DNP3 yet. It explains the words and the shape of
the protocol that the other documents of `go-dnp3` assume. It does not
replace IEEE 1815.

## What it is

DNP3, the Distributed Network Protocol, connects a control centre to
equipment in the field: substations, pumping stations, pipelines. It is the
usual SCADA protocol of electric and water utilities in North America, and is
common in Australia and the United Kingdom. IEEE 1815-2012 is the standard;
the DNP Users Group maintains the protocol and its test procedures.

It was designed for slow and unreliable lines. That explains its main idea: a
device does not only report what a value is now, it keeps a list of what
changed and when, so that nothing is lost while the line is down.

`go-dnp3` implements both sides; [LIMITATIONS.md](LIMITATIONS.md) lists what
it does not do.

## Roles and data model

The **master** is in the control centre and asks. The **outstation** is in
the field and answers. An outstation may also be allowed to report on its
own, in an **unsolicited response**.

An outstation has **points** of a few types, each type numbered from 0:

| Point type | Example |
|---|---|
| Binary input | breaker closed |
| Analog input | 231.4 V |
| Counter | energy in pulses |
| Binary output | trip the breaker |
| Analog output | a set-point |

A **group** says what kind of object it is and a **variation** how it is
encoded: group 30 is an analog input, and variation 5 is a 32-bit
floating-point value with flags. People write `g30v5`.

A point has two sides. Its **static** value is the value now. Its **events**
are the recorded changes, and each belongs to **class** 1, 2 or 3, which the
utility uses as priorities. **Class 0** means all static values.

## On the wire

DNP3 runs over TCP or UDP, port 20000, or over a serial line. It brings its
own layers either way:

```text
TCP or UDP port 20000, or serial
  └─ Link            start octets 05 64, addresses, a CRC for every 16 octets
       └─ Transport       splits a message into link frames
            └─ Application     function code, objects
```

| Layer | Role | Package |
|---|---|---|
| Link | frames of at most 292 octets, 16-bit addresses | `link` |
| Transport | one octet: first, last, sequence number | `transport` |
| Application | requests, responses, objects | `app` |
| Roles | master and outstation | `client`, `server` |

Master and outstation each have a link address, also over TCP: a wrong
address is a common reason for silence.

## A typical exchange

```mermaid
sequenceDiagram
    participant M as Master
    participant O as Outstation
    M->>O: READ class 1, 2, 3 and 0 (integrity poll)
    O-->>M: RESPONSE: events, then static values
    M->>O: CONFIRM (the events may be deleted)
    Note over O: a breaker opens
    O-->>M: UNSOLICITED RESPONSE: g2 event with time
    M->>O: CONFIRM
    M->>O: SELECT: close output 3
    O-->>M: RESPONSE: accepted
    M->>O: OPERATE: close output 3
    O-->>M: RESPONSE: success
```

- The outstation keeps an event until the master confirms it. After a lost
  answer, it sends the event again.
- SELECT and OPERATE are two steps so that a damaged or misdirected message
  cannot move equipment. DIRECT OPERATE does it in one.
- Every response carries the **IIN** bits, which report for example that the
  outstation has restarted, needs the time, or lost events.

## Terms

| Term | Meaning |
|---|---|
| RTU | remote terminal unit: the usual outstation |
| Integrity poll | a read of all events and all static values |
| Event poll | a read of the events only |
| Class | the group an event is assigned to: 1, 2 or 3; class 0 is static data |
| Deadband | how far an analog value has to move to cause an event |
| IIN | internal indications: two octets of status in every response |
| CROB | control relay output block: the command to a binary output |
| Qualifier | the octet that says how points are addressed: a range, a count or a list |
| Fragment | one application message; a long response has several |

## Security

Plain DNP3 has none: whoever reaches the outstation can operate it. The CRCs
find line noise, not attacks. Two protections exist. **TLS** protects the
connection (IEC 62351-3). **Secure Authentication** (version 5 in IEEE
1815-2012) makes the peer prove who it is before a critical request is
carried out, and does not encrypt. [SECURITY.md](SECURITY.md) has the
settings of this library.

## What to read next

- [README.md](README.md): install, master and outstation
- [OBJECTS.md](OBJECTS.md): every group and variation the library knows
- [LIMITATIONS.md](LIMITATIONS.md): what is not implemented
- IEEE 1815-2012, sold by IEEE; the
  [DNP Users Group](https://www.dnp.org/) has overviews and test procedures
