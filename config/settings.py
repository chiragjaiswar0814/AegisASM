import os
from dataclasses import dataclass

from dotenv import load_dotenv


@dataclass(frozen=True)
class Settings:
    shodan_api_key: str | None
    discord_webhook: str | None

    @staticmethod
    def load() -> "Settings":
        load_dotenv(override=False)

        shodan_api_key = os.getenv("SHODAN_API_KEY") or None
        discord_webhook = os.getenv("DISCORD_WEBHOOK") or None

        return Settings(
            shodan_api_key=shodan_api_key,
            discord_webhook=discord_webhook,
        )
