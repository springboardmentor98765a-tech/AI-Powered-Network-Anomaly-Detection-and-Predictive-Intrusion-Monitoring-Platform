from ipaddress import IPv4Address, IPv6Address

from pydantic import BaseModel, Field, field_validator


class MLAlertDetectionRequest(BaseModel):

    source_reference: str = Field(
        min_length=1,
        max_length=200
    )

    features: dict[str, float]

    source_ip: IPv4Address | IPv6Address | None = None

    destination_ip: IPv4Address | IPv6Address | None = None

    @field_validator("source_reference")
    @classmethod
    def validate_source_reference(cls, value):

        value = value.strip()

        if not value:

            raise ValueError(
                "Source reference cannot be empty."
            )

        return value