"""Bounded ciphertext transport. A stored row is never proof of authenticity."""
import re

from acl_service.infrastructure.plane_lanes import LaneCapacity, PlaneLanes, validate_lane

LANE_PATH = re.compile(r"/api/v1/acl/sociacl/(?:contact-lanes|first-contact)/[0-9a-f]{64}/messages")
MAX_CIPHERTEXT = 65536


def is_contact_lane_path(path: str, method: str) -> bool:
    return method in {"GET", "POST"} and LANE_PATH.fullmatch(path) is not None


def store():
    return PlaneLanes("contact-lanes", 32, MAX_CIPHERTEXT)
