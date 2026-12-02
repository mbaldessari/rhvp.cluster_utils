#!/usr/bin/env python
"""
Base class for Vault integration tests to eliminate code duplication
"""

import subprocess
import sys
import time
import unittest
from pathlib import Path

import requests


class VaultTestBase(unittest.TestCase):
    """Base class for Vault integration tests with shared setup/teardown functionality"""

    @classmethod
    def setUpClass(cls):
        """Set up Vault container and wait for it to be ready"""
        cls.vault_addr = "http://localhost:8200"
        cls.vault_token = "myroot"
        cls.test_dir = Path(__file__).parent
        cls.collection_root = cls.test_dir.parent.parent

        # Start Vault container using direct podman command
        print("Starting Vault container...")

        # Clean up any existing container with the same name
        subprocess.run(
            ["podman", "stop", "vault-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        subprocess.run(
            ["podman", "rm", "vault-test"], capture_output=True, text=True, check=False
        )

        # Create a volume for vault data (if it doesn't exist)
        subprocess.run(
            ["podman", "volume", "create", "vault-data"],
            capture_output=True,
            text=True,
            check=False,
        )
        # Ignore errors if volume already exists

        # Start the vault container
        result = subprocess.run(
            [
                "podman",
                "run",
                "-d",
                "--name",
                "vault-test",
                "--rm",  # Auto-remove when stopped
                "-p",
                "8200:8200",
                "-e",
                "VAULT_DEV_ROOT_TOKEN_ID=myroot",
                "-e",
                "VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200",
                "-e",
                "VAULT_ADDR=http://0.0.0.0:8200",
                "--cap-add",
                "IPC_LOCK",
                "-v",
                "vault-data:/vault/data",
                "-v",
                f"{cls.test_dir}/vault-config:/vault/config",
                "docker.io/hashicorp/vault:1.15.2",
                "vault",
                "server",
                "-dev",
                "-dev-root-token-id=myroot",
                "-dev-listen-address=0.0.0.0:8200",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        if result.returncode != 0:
            raise Exception(f"Failed to start Vault container: {result.stderr}")

        # Wait for Vault to be ready
        cls._wait_for_vault()

        # Perform any subclass-specific setup
        cls._subclass_setup()

    @classmethod
    def tearDownClass(cls):
        """Clean up Vault container"""
        print("Stopping Vault container...")

        # Stop and remove the container (--rm flag will auto-remove it)
        subprocess.run(
            ["podman", "stop", "vault-test"],
            capture_output=True,
            text=True,
            check=False,
        )

        # Clean up the volume
        subprocess.run(
            ["podman", "volume", "rm", "vault-data"],
            capture_output=True,
            text=True,
            check=False,
        )

    @classmethod
    def _wait_for_vault(cls, timeout=30):
        """Wait for Vault to be ready"""
        print("Waiting for Vault to be ready...")
        start_time = time.time()
        last_exc = None
        last_status = None
        while time.time() - start_time < timeout:
            try:
                response = requests.get(f"{cls.vault_addr}/v1/sys/health", timeout=5)
                if response.status_code in [200, 429, 472, 473]:
                    print("Vault is ready!")
                    return
                last_status = response.status_code
                last_exc = None
            except requests.RequestException as exc:
                last_exc = exc
            time.sleep(2)
        detail = f"exception: {last_exc}" if last_exc else f"status code: {last_status}"
        raise TimeoutError(
            f"Vault at {cls.vault_addr}/v1/sys/health did not become ready within {timeout}s. Last {detail}"
        ) from last_exc

    @classmethod
    def _subclass_setup(cls):
        """Override in subclasses for additional setup after Vault is ready"""
        pass

    def _vault_request(self, method, path, data=None):
        """Make a request to Vault API"""
        headers = {"X-Vault-Token": self.vault_token}
        url = f"{self.vault_addr}/v1/{path}"

        if method.upper() == "GET":
            response = requests.get(url, headers=headers)
        elif method.upper() == "LIST":
            # LIST method uses a specific request
            response = requests.request("LIST", url, headers=headers)
        elif method.upper() == "POST":
            response = requests.post(url, json=data, headers=headers)
        elif method.upper() == "PUT":
            response = requests.put(url, json=data, headers=headers)
        else:
            raise ValueError(f"Unsupported method: {method}")

        return response

    @staticmethod
    def check_podman_availability():
        """Check if Podman is available and running - call this in __main__"""
        try:
            subprocess.run(["podman", "--version"], capture_output=True, check=True)
        except (subprocess.CalledProcessError, FileNotFoundError):
            print("ERROR: Podman is not available. Integration tests cannot run.")
            sys.exit(1)

        try:
            subprocess.run(["podman", "info"], capture_output=True, check=True)
        except (subprocess.CalledProcessError, FileNotFoundError):
            print("ERROR: Podman is not running. Integration tests cannot run.")
            sys.exit(1)
