# Authored foreground multipart client lifetime

Loop 47's threat hunter followed a routine support archive from its
endpoint file read to the HTTP request and response. The exact endpoint
process ends 15.664 seconds before the response file starts. In the
canonical evidence, the source process starts at 16:36:13.792479 UTC,
reads the archive at 16:36:40.588870, and remains present when the source
transport starts at 16:36:40.709870. The transport nevertheless has no
initiating PID and the process is closed one millisecond later.
[Prior independent report](../loop-47/threat-hunter-report.md)

The network planner applies a generic upper age of 17 seconds for an
unmatched Linux curl process. Explicit proxy request resolution already
recognizes the exact multipart command and the pending storyline close
keeps the process available for its typed dependent. The physical
client leg applies the generic age again and loses that exact identity
before the network owner can acquire its existing process hold.

Verify both direct HTTP and explicit forward-proxy client legs. Limit
admission to a live, explicitly supplied storyline process that owns the
multipart command. The canonical network hold should keep that process
through the client's transport close. Retain the stale-PID check for
unrelated commands and the existing hard session deadline.
