"""Regression tests for Layer 6 compartment authorization."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[2] / "code" / "python"))

from layer6_phi import PHIManager  # noqa: E402


def make_manager():
    manager = PHIManager(b"test-only-key" * 4)
    resource = {
        "resourceType": "Patient",
        "id": "synthetic-record",
        "name": [{"family": "Example"}],
    }
    compartment_id = manager.store_phi(
        resource,
        "Patient",
        "synthetic-record",
        user_id="owner",
        access_list={"owner"},
    )
    return manager, compartment_id, resource


def test_system_name_does_not_bypass_read_access():
    manager, compartment_id, _ = make_manager()

    with pytest.raises(PermissionError):
        manager.retrieve_phi(compartment_id, user_id="system")


def test_system_name_does_not_bypass_update_access():
    manager, compartment_id, resource = make_manager()

    with pytest.raises(PermissionError):
        manager.update_phi(compartment_id, resource, user_id="system")


def test_system_name_does_not_bypass_delete_access():
    manager, compartment_id, _ = make_manager()

    with pytest.raises(PermissionError):
        manager.delete_phi(compartment_id, user_id="system")


def test_unauthorized_user_cannot_grant_access():
    manager, compartment_id, _ = make_manager()

    with pytest.raises(PermissionError):
        manager.grant_access(compartment_id, "recipient", granting_user="attacker")

    with pytest.raises(PermissionError):
        manager.retrieve_phi(compartment_id, user_id="recipient")


def test_unauthorized_user_cannot_revoke_access():
    manager, compartment_id, _ = make_manager()

    with pytest.raises(PermissionError):
        manager.revoke_access(compartment_id, "owner", revoking_user="attacker")

    assert manager.retrieve_phi(compartment_id, user_id="owner")["data"]["id"] == (
        "synthetic-record"
    )


def test_authorized_access_management_still_works():
    manager, compartment_id, resource = make_manager()

    manager.grant_access(compartment_id, "recipient", granting_user="owner")
    assert manager.retrieve_phi(compartment_id, user_id="recipient")["data"]["id"] == (
        "synthetic-record"
    )
    manager.update_phi(compartment_id, resource, user_id="recipient")
    manager.revoke_access(compartment_id, "recipient", revoking_user="owner")

    with pytest.raises(PermissionError):
        manager.retrieve_phi(compartment_id, user_id="recipient")
