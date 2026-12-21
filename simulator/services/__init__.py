"""Demo microservices for the live environment (``--profile observability``).

These are SIMULATED services: their business logic is a stand-in. Their telemetry is real (a real
connection pool against a real PostgreSQL database, exported through Prometheus, Loki and
OpenTelemetry), so live incidents emerge from actual behaviour rather than from fixtures.
"""
