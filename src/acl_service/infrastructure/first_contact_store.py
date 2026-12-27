"""Public request transport. Storage never accepts a contact or grants access."""
import re

from acl_service.infrastructure.plane_lanes import LaneCapacity, PlaneLanes, validate_lane

LANE_PATH = re.compile(r"/api/v1/acl/sociacl/first-contact/[0-9a-f]{64}/messages")
MAX_CIPHERTEXT = 8192


def is_first_contact_path(path: str, method: str) -> bool:
    return method in {"GET", "POST"} and LANE_PATH.fullmatch(path) is not None


def store():
    return PlaneLanes("first-contact", 94, MAX_CIPHERTEXT)
