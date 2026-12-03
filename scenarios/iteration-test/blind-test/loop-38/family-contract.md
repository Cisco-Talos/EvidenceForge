# eCAR ordering for Mac preauthentication process stages

The completed loop 37 panel again matched preauthentication SSH daemon
transitions across the native Mac logs and eCAR. Both eCAR process
transitions appear 3 ms after the login even though the underlying exec
precedes native authentication by 0.95–0.99 seconds. A real-engine source
trace shows that the session login guard moves a preauthentication fork
past login. The delayed fork and the recorded process frontier then
push the otherwise correctly timed next executable transition.

The endpoint source timing planner owns the projection. The receiver
can have a reserved session ID before its macOS process credentials have
an authenticated audit origin. Such macOS eCAR process lifecycles need
their existing process order and clock constraints without an
authenticated-session login floor. Once the canonical credentials carry
the audit origin, the guard still keeps the authenticated descendants
inside their visible session. Native Mac sources retain the canonical
fork, authentication and close timeline.

Exercise the exact native endpoint and cross-platform caller routes,
transport-before-login, pre-auth exec-before-login, authenticated
shell-after-login, and the native source/normalized identity joins.
