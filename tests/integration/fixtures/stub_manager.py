"""Stub Manager agent for process-lifecycle tests (see stub_agent)."""

import asyncio
import sys

import stub_agent

if __name__ == "__main__":
    sys.argv += ["--kind", "manager"]
    asyncio.run(stub_agent.main())
