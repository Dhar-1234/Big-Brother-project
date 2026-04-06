"""Start the Ignite Local Agent."""

from ignite.local.agent import LocalAgent
from ignite.local.config import LocalAgentConfig


def main():
    config = LocalAgentConfig.from_env()
    agent = LocalAgent(config)
    agent.start()


if __name__ == "__main__":
    main()
