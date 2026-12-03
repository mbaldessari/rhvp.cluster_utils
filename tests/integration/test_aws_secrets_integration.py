#!/usr/bin/env python

# Copyright 2022 Red Hat, Inc.
# All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

"""
Integration tests for AWS Secrets Manager using the AWS Emulator
"""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import requests
import yaml


class TestAWSSecretsManagerIntegration(unittest.TestCase):
    """Test AWS Secrets Manager integration using the AWS Emulator"""

    @classmethod
    def setUpClass(cls):
        """Set up the AWS Emulator for the entire test class"""
        print("Setting up AWS Emulator for AWS Secrets Manager integration tests...")

        cls.test_dir = Path(__file__).parent
        cls.collection_root = cls.test_dir.parent.parent
        cls.container_name = "aws-emulator-test"
        cls.emulator_port = "9297"
        cls.image_name = "aws-emulator:local"
        cls.emulator_home = Path.home() / ".aws" / "emulator" / cls.emulator_port
        cls.ca_bundle_path = cls.emulator_home / "ca.pem"

        # Set up AWS environment variables
        cls.aws_env = {
            "AWS_ENDPOINT_URL": f"https://127.0.0.1:{cls.emulator_port}",
            "AWS_CA_BUNDLE": str(cls.ca_bundle_path),
            "AWS_ACCESS_KEY_ID": "test",
            "AWS_SECRET_ACCESS_KEY": "test",
            "AWS_DEFAULT_REGION": "us-east-1",
            "AWS_EC2_METADATA_DISABLED": "true",
            "AWS_DISABLE_HOST_PREFIX_INJECTION": "true",
        }

        # Apply environment variables
        for key, value in cls.aws_env.items():
            os.environ[key] = value

        # Build the emulator image if needed
        cls._build_emulator_image()

        # Start the AWS Emulator
        cls._start_emulator()

        # Wait for emulator to be ready
        cls._wait_for_emulator()

        # Test connectivity
        cls._test_connectivity()

        print("AWS Emulator is ready for testing")

    @classmethod
    def tearDownClass(cls):
        """Clean up the AWS Emulator after all tests"""
        print("Cleaning up AWS Emulator...")

        # Clean up test data
        cls._cleanup_test_data()

        # Stop the emulator
        cls._stop_emulator()

        # Clean up environment variables
        for key in [
            "AWS_ENDPOINT_URL",
            "AWS_CA_BUNDLE",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_DEFAULT_REGION",
            "AWS_EC2_METADATA_DISABLED",
            "AWS_DISABLE_HOST_PREFIX_INJECTION",
        ]:
            os.environ.pop(key, None)

    def setUp(self):
        """Set up for each test"""
        # Clean up any existing test data
        self._cleanup_test_data()

    @classmethod
    def _is_emulator_running(cls):
        """Check if the AWS Emulator container is running"""
        result = subprocess.run(
            ["podman", "ps", "--format", "table {{.Names}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        return cls.container_name in result.stdout

    @classmethod
    def _build_emulator_image(cls):
        """Build the AWS Emulator container image if it doesn't already exist"""
        result = subprocess.run(
            ["podman", "image", "exists", cls.image_name],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode == 0:
            print("AWS Emulator image already exists, skipping build")
            return

        print("Building AWS Emulator image...")
        dockerfile = cls.test_dir / "Dockerfile.aws-emulator"
        result = subprocess.run(
            [
                "podman",
                "build",
                "-t",
                cls.image_name,
                "-f",
                str(dockerfile),
                str(cls.test_dir),
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        if result.returncode != 0:
            raise Exception(f"Failed to build AWS Emulator image: {result.stderr}")

        print("AWS Emulator image built successfully")

    @classmethod
    def _start_emulator(cls):
        """Start the AWS Emulator container"""
        print("Starting AWS Emulator container...")

        if cls._is_emulator_running():
            print("AWS Emulator container is already running")
            return

        # Remove any existing stopped container
        subprocess.run(
            ["podman", "rm", "-f", cls.container_name],
            capture_output=True,
            text=True,
            check=False,
        )

        result = subprocess.run(
            [
                "podman",
                "run",
                "-d",
                "--name",
                cls.container_name,
                "-p",
                f"{cls.emulator_port}:9297",
                "--memory=2g",
                "--memory-swap=2g",
                cls.image_name,
                "--auth",
                "off",
                "--telemetry",
                "off",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        if result.returncode != 0:
            raise Exception(f"Failed to start AWS Emulator container: {result.stderr}")

        print("AWS Emulator container started")

    @classmethod
    def _stop_emulator(cls):
        """Stop and remove the AWS Emulator container"""
        print("Stopping AWS Emulator container...")

        if cls._is_emulator_running():
            subprocess.run(
                ["podman", "stop", cls.container_name],
                capture_output=True,
                text=True,
                check=False,
            )
            subprocess.run(
                ["podman", "rm", cls.container_name],
                capture_output=True,
                text=True,
                check=False,
            )
            print("AWS Emulator container stopped and removed")
        else:
            print("AWS Emulator container is not running")

    @classmethod
    def _wait_for_emulator(cls, timeout=90):
        """Wait for the AWS Emulator to be ready"""
        print("Waiting for AWS Emulator to be ready...")
        start_time = time.time()

        # Ensure the host-side directory for the CA cert exists
        cls.emulator_home.mkdir(parents=True, exist_ok=True)

        # Phase 1: Extract ca.pem from the container (it generates TLS certs on startup)
        container_ca_path = "/home/emulator/.aws/emulator/9297/ca.pem"
        while time.time() - start_time < timeout:
            result = subprocess.run(
                [
                    "podman",
                    "cp",
                    f"{cls.container_name}:{container_ca_path}",
                    str(cls.ca_bundle_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode == 0 and cls.ca_bundle_path.exists():
                break
            time.sleep(2)
        else:
            logs = subprocess.run(
                ["podman", "logs", cls.container_name],
                capture_output=True,
                text=True,
                check=False,
            )
            raise TimeoutError(
                f"Could not extract ca.pem from container within {timeout}s. "
                f"Container logs:\n{logs.stderr or logs.stdout}"
            )

        # Phase 2: Poll the health endpoint using the extracted CA cert
        last_exc = None
        while time.time() - start_time < timeout:
            try:
                response = requests.get(
                    f"https://127.0.0.1:{cls.emulator_port}/__admin/health",
                    verify=str(cls.ca_bundle_path),
                    timeout=5,
                )
                if response.status_code == 200:
                    print("AWS Emulator is ready!")
                    return
            except requests.RequestException as exc:
                last_exc = exc
            time.sleep(2)

        url = f"https://127.0.0.1:{cls.emulator_port}/__admin/health"
        detail = f"exception: {last_exc}" if last_exc else "unknown error"
        raise TimeoutError(
            f"AWS Emulator at {url} did not become ready within {timeout}s. "
            f"Last {detail}"
        ) from last_exc

    @classmethod
    def _test_connectivity(cls):
        """Test AWS CLI connectivity to the AWS Emulator"""
        print("Testing AWS CLI connectivity to the AWS Emulator...")

        result = subprocess.run(
            [
                "aws",
                "secretsmanager",
                "list-secrets",
            ],
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, **cls.aws_env},
        )

        if result.returncode == 0:
            print("AWS CLI connectivity test passed")
        else:
            raise Exception(f"AWS CLI connectivity test failed: {result.stderr}")

    @classmethod
    def _cleanup_test_data(cls):
        """Clean up test data from the AWS Emulator"""
        print("Cleaning up test data...")

        result = subprocess.run(
            [
                "aws",
                "secretsmanager",
                "list-secrets",
                "--query",
                "SecretList[].Name",
                "--output",
                "text",
            ],
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, **cls.aws_env},
        )

        if result.returncode == 0 and result.stdout.strip():
            secret_names = result.stdout.strip().split()
            for secret_name in secret_names:
                if secret_name and secret_name != "None":
                    subprocess.run(
                        [
                            "aws",
                            "secretsmanager",
                            "delete-secret",
                            "--secret-id",
                            secret_name,
                            "--force-delete-without-recovery",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                        env={**os.environ, **cls.aws_env},
                    )

        print("Test data cleanup completed")

    def test_aws_secrets_manager_basic_functionality(self):
        """Test basic AWS Secrets Manager functionality with the AWS Emulator"""

        # Create a test secret using AWS CLI
        secret_data = {
            "username": "testuser",
            "password": "testpass123",
            "database": "mydb",
        }

        result = subprocess.run(
            [
                "aws",
                "secretsmanager",
                "create-secret",
                "--name",
                "test-basic-secret",
                "--description",
                "Test secret for integration testing",
                "--secret-string",
                json.dumps(secret_data),
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(
            result.returncode, 0, f"Failed to create secret: {result.stderr}"
        )

        # Verify secret was created
        result = subprocess.run(
            [
                "aws",
                "secretsmanager",
                "get-secret-value",
                "--secret-id",
                "test-basic-secret",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(
            result.returncode, 0, f"Failed to retrieve secret: {result.stderr}"
        )

        # Parse the response
        response = json.loads(result.stdout)
        retrieved_data = json.loads(response["SecretString"])

        self.assertEqual(retrieved_data, secret_data)

    def test_aws_secrets_via_ansible_playbook(self):
        """Test AWS Secrets Manager integration via Ansible playbook"""

        # Create test files for different field types
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("test-file-content")
            test_file_path = f.name

        with tempfile.NamedTemporaryFile(mode="w", suffix=".ini", delete=False) as f:
            f.write("[default]\napi_key=test-key-from-ini\nregion=us-west-2\n")
            test_ini_path = f.name

        try:
            # Create a test values-secret YAML configuration
            test_values_data = {
                "version": "3.0",
                "secretstore": "aws-secrets-manager",
                "awsConfig": {
                    "prefix": "test/",
                    "region": "us-east-1",
                    "defaultTags": {
                        "Environment": "test",
                        "ManagedBy": "integration-test",
                    },
                },
                "secrets": {
                    "app-config": {
                        "secretName": "custom-app-config",
                        "description": "Application configuration secrets",
                        "tags": {"Application": "test-app"},
                        "username": "testuser",
                        "password": "testpass123",
                        "file_content": f"file://{test_file_path}",
                        "ini_value": f"ini://{test_ini_path}:default:api_key",
                        "database_url": "postgresql://localhost:5432/testdb",
                        "port": 5432,
                        "enabled": True,
                    },
                    "simple-secret": {
                        "api_key": "test-api-key-123",
                        "service_url": "https://api.example.com",
                    },
                },
            }

            # Write the test values file
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".yaml", delete=False
            ) as f:
                yaml.dump(test_values_data, f)
                test_values_file = f.name

            # Create an Ansible playbook for testing
            playbook_content = f"""---
- hosts: localhost
  connection: local
  gather_facts: false
  vars:
    ansible_python_interpreter: "{sys.executable}"
  tasks:
    - name: Load secrets into AWS Secrets Manager
      rhvp.cluster_utils.vault_load_secrets:
        values_secrets: "{test_values_file}"
      environment:
        AWS_ENDPOINT_URL: "https://127.0.0.1:{self.emulator_port}"
        AWS_CA_BUNDLE: "{self.ca_bundle_path}"
        AWS_ACCESS_KEY_ID: "test"
        AWS_SECRET_ACCESS_KEY: "test"
        AWS_DEFAULT_REGION: "us-east-1"
        AWS_EC2_METADATA_DISABLED: "true"
        AWS_DISABLE_HOST_PREFIX_INJECTION: "true"
      register: result

    - name: Display result
      debug:
        var: result
"""

            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".yml", delete=False
            ) as f:
                f.write(playbook_content)
                playbook_file = f.name

            try:
                # Run ansible-playbook
                result = subprocess.run(
                    ["ansible-playbook", playbook_file, "-v"],
                    cwd=self.collection_root,
                    capture_output=True,
                    text=True,
                    check=False,
                    env={
                        **os.environ,
                        "ANSIBLE_COLLECTIONS_PATH": str(
                            self.collection_root.parent.parent
                        ),
                        **self.aws_env,
                    },
                )

                print("Ansible playbook output:")
                print("STDOUT:", result.stdout)
                print("STDERR:", result.stderr)
                print("Return code:", result.returncode)

                # Check if playbook succeeded
                self.assertEqual(
                    result.returncode, 0, f"Ansible playbook failed: {result.stderr}"
                )

                # The exact success message may vary, but we should see some indication of success
                success_indicators = ["secrets injected", "changed", "ok="]
                found_success = any(
                    indicator in result.stdout for indicator in success_indicators
                )
                self.assertTrue(
                    found_success, "No success indicators found in playbook output"
                )

            finally:
                os.unlink(playbook_file)
                os.unlink(test_values_file)

        finally:
            # Clean up test files
            for path in [test_file_path, test_ini_path]:
                if os.path.exists(path):
                    os.unlink(path)

        # Verify secrets were created in the emulator
        self._verify_secrets_in_emulator()

    def test_aws_secrets_with_optional_fields(self):
        """Test AWS secrets with optional fields"""

        # Create a test values-secret YAML with optional fields
        test_values_data = {
            "version": "3.0",
            "secretstore": "aws-secrets-manager",
            "secrets": {
                "optional-test": {
                    "required_field": "required-value",
                    "optional_file": {
                        "value": "file:///nonexistent/file.txt",
                        "optional": True,
                    },
                    "optional_ini": {
                        "value": "ini:///nonexistent/file.ini:section:key",
                        "optional": True,
                    },
                }
            },
        }

        # Write the test values file
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as f:
            yaml.dump(test_values_data, f)
            test_values_file = f.name

        # Create an Ansible playbook for testing
        playbook_content = f"""---
- hosts: localhost
  connection: local
  gather_facts: false
  vars:
    ansible_python_interpreter: "{sys.executable}"
  tasks:
    - name: Load secrets with optional fields
      rhvp.cluster_utils.vault_load_secrets:
        values_secrets: "{test_values_file}"
      environment:
        AWS_ENDPOINT_URL: "https://127.0.0.1:{self.emulator_port}"
        AWS_CA_BUNDLE: "{self.ca_bundle_path}"
        AWS_ACCESS_KEY_ID: "test"
        AWS_SECRET_ACCESS_KEY: "test"
        AWS_DEFAULT_REGION: "us-east-1"
        AWS_EC2_METADATA_DISABLED: "true"
        AWS_DISABLE_HOST_PREFIX_INJECTION: "true"
      register: result

    - name: Display result
      debug:
        var: result
"""

        with tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False) as f:
            f.write(playbook_content)
            playbook_file = f.name

        try:
            # Run ansible-playbook
            result = subprocess.run(
                ["ansible-playbook", playbook_file, "-v"],
                cwd=self.collection_root,
                capture_output=True,
                text=True,
                check=False,
                env={
                    **os.environ,
                    "ANSIBLE_COLLECTIONS_PATH": str(self.collection_root.parent.parent),
                    **self.aws_env,
                },
            )

            print("Optional fields test output:")
            print("STDOUT:", result.stdout)
            print("STDERR:", result.stderr)
            print("Return code:", result.returncode)

            # The playbook should succeed even with missing optional files
            self.assertEqual(
                result.returncode, 0, f"Ansible playbook failed: {result.stderr}"
            )

        finally:
            os.unlink(playbook_file)
            os.unlink(test_values_file)

    def test_aws_secrets_ini_base64_integration(self):
        """Test AWS Secrets Manager integration with ini+base64:// instructions"""

        # Copy the test ini file to a temporary location accessible by the test
        test_config_file = "/tmp/test-config.ini"
        with open(self.test_dir / "test-config.ini", "r") as src:
            with open(test_config_file, "w") as dst:
                dst.write(src.read())

        # Load the test values file with ini+base64:// instructions
        test_values_file = str(self.test_dir / "test-values-secret-v3-aws.yaml")

        # Create an Ansible playbook for testing
        playbook_content = f"""---
- hosts: localhost
  connection: local
  gather_facts: false
  vars:
    ansible_python_interpreter: "{sys.executable}"
  tasks:
    - name: Load secrets with ini+base64 into AWS Secrets Manager
      rhvp.cluster_utils.vault_load_secrets:
        values_secrets: "{test_values_file}"
      environment:
        AWS_ENDPOINT_URL: "https://127.0.0.1:{self.emulator_port}"
        AWS_CA_BUNDLE: "{self.ca_bundle_path}"
        AWS_ACCESS_KEY_ID: "test"
        AWS_SECRET_ACCESS_KEY: "test"
        AWS_DEFAULT_REGION: "us-east-1"
        AWS_EC2_METADATA_DISABLED: "true"
        AWS_DISABLE_HOST_PREFIX_INJECTION: "true"
      register: result

    - name: Display result
      debug:
        var: result
"""

        with tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False) as f:
            f.write(playbook_content)
            playbook_file = f.name

        try:
            # Run ansible-playbook
            result = subprocess.run(
                ["ansible-playbook", playbook_file, "-v"],
                cwd=self.collection_root,
                capture_output=True,
                text=True,
                check=False,
                env={
                    **os.environ,
                    "ANSIBLE_COLLECTIONS_PATH": str(self.collection_root.parent.parent),
                    **self.aws_env,
                },
            )

            print("AWS ini+base64 integration test output:")
            print("STDOUT:", result.stdout)
            print("STDERR:", result.stderr)
            print("Return code:", result.returncode)

            # Check if playbook succeeded
            self.assertEqual(
                result.returncode, 0, f"Ansible playbook failed: {result.stderr}"
            )

            # The exact success message may vary, but we should see some indication of success
            success_indicators = ["secrets injected", "changed", "ok="]
            found_success = any(
                indicator in result.stdout for indicator in success_indicators
            )
            self.assertTrue(
                found_success, "No success indicators found in playbook output"
            )

        finally:
            os.unlink(playbook_file)
            if os.path.exists(test_config_file):
                os.unlink(test_config_file)

        # Verify ini+base64 secrets were created in the emulator
        self._verify_ini_base64_secrets_in_emulator()

    def _verify_ini_base64_secrets_in_emulator(self):
        """Verify that ini+base64:// secrets were properly stored"""

        # List all secrets
        result = subprocess.run(
            [
                "aws",
                "secretsmanager",
                "list-secrets",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        if result.returncode != 0:
            self.fail(f"Failed to list secrets: {result.stderr}")

        secrets_list = json.loads(result.stdout)
        secret_names = [secret["Name"] for secret in secrets_list["SecretList"]]

        # Verify expected secrets exist (with prefix)
        expected_secrets = [
            "test-pattern/database/credentials",
            "test-pattern/config/ini-base64-test",
            "test-pattern/registry/auth-config",
            "aws-test-api-keys",  # No custom secretName, so uses key name
        ]

        for expected_secret in expected_secrets:
            found = any(expected_secret in name for name in secret_names)
            self.assertTrue(
                found,
                f"Expected secret '{expected_secret}' not found in {secret_names}",
            )

        # Verify ini+base64 secret content
        for secret_name in secret_names:
            if "ini-base64-test" in secret_name:
                result = subprocess.run(
                    [
                        "aws",
                        "secretsmanager",
                        "get-secret-value",
                        "--secret-id",
                        secret_name,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )

                if result.returncode == 0:
                    response = json.loads(result.stdout)
                    secret_data = json.loads(response["SecretString"])

                    # Verify plain ini:// value (should be plain text)
                    self.assertIn("plain_value", secret_data)
                    self.assertEqual(secret_data["plain_value"], "test_api_key_12345")

                    # Verify ini+base64:// values (should be base64 encoded)
                    import base64

                    # Test auth_token value
                    self.assertIn("encoded_value", secret_data)
                    encoded_auth_token = secret_data["encoded_value"]
                    decoded_auth_token = base64.b64decode(encoded_auth_token).decode(
                        "utf-8"
                    )
                    self.assertEqual(decoded_auth_token, "dGVzdF9hdXRoX3Rva2VuXzY3ODkw")

                    # Test registry_auth with section
                    self.assertIn("encoded_with_section", secret_data)
                    encoded_registry_auth = secret_data["encoded_with_section"]
                    decoded_registry_auth = base64.b64decode(
                        encoded_registry_auth
                    ).decode("utf-8")
                    self.assertEqual(decoded_registry_auth, "dGVzdDp0ZXN0cGFzcw==")

                    # Test database connection string
                    self.assertIn("database_connection", secret_data)
                    encoded_db_connection = secret_data["database_connection"]
                    decoded_db_connection = base64.b64decode(
                        encoded_db_connection
                    ).decode("utf-8")
                    self.assertEqual(
                        decoded_db_connection,
                        "postgresql://testuser:testpass@localhost:5432/testdb",
                    )

                    # Test password from ini
                    self.assertIn("password_from_ini", secret_data)
                    encoded_password = secret_data["password_from_ini"]
                    decoded_password = base64.b64decode(encoded_password).decode(
                        "utf-8"
                    )
                    self.assertEqual(decoded_password, "secret_db_password")

                    break

        # Verify registry secret
        for secret_name in secret_names:
            if "registry/auth-config" in secret_name:
                result = subprocess.run(
                    [
                        "aws",
                        "secretsmanager",
                        "get-secret-value",
                        "--secret-id",
                        secret_name,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )

                if result.returncode == 0:
                    response = json.loads(result.stdout)
                    secret_data = json.loads(response["SecretString"])

                    # Verify registry data
                    self.assertEqual(
                        secret_data["registry_url"], "registry.example.com"
                    )
                    self.assertEqual(
                        secret_data["username"], "testuser"
                    )  # Plain ini:// value

                    # Auth data should be base64 encoded
                    import base64

                    encoded_auth = secret_data["auth_data"]
                    original_auth = base64.b64decode(encoded_auth).decode("utf-8")
                    self.assertEqual(original_auth, "dGVzdDp0ZXN0cGFzcw==")

                    break

        print("All AWS Secrets Manager ini+base64:// secrets verified successfully!")

    def _verify_secrets_in_emulator(self):
        """Verify that secrets were properly stored"""

        # List all secrets
        result = subprocess.run(
            [
                "aws",
                "secretsmanager",
                "list-secrets",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        if result.returncode != 0:
            self.fail(f"Failed to list secrets: {result.stderr}")

        secrets_list = json.loads(result.stdout)
        secret_names = [secret["Name"] for secret in secrets_list["SecretList"]]

        # Verify expected secrets exist
        expected_secrets = ["test/custom-app-config", "simple-secret"]
        for expected_secret in expected_secrets:
            # Secrets may have the prefix, so check if any secret name contains the expected name
            found = any(expected_secret in name for name in secret_names)
            self.assertTrue(
                found,
                f"Expected secret '{expected_secret}' not found in {secret_names}",
            )

        # Verify we can retrieve a specific secret's value
        for secret_name in secret_names:
            if "custom-app-config" in secret_name:
                result = subprocess.run(
                    [
                        "aws",
                        "secretsmanager",
                        "get-secret-value",
                        "--secret-id",
                        secret_name,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )

                if result.returncode == 0:
                    response = json.loads(result.stdout)
                    secret_data = json.loads(response["SecretString"])

                    # Verify some expected fields
                    self.assertIn("username", secret_data)
                    self.assertEqual(secret_data["username"], "testuser")
                    self.assertIn("file_content", secret_data)
                    self.assertEqual(secret_data["file_content"], "test-file-content")
                    self.assertIn("ini_value", secret_data)
                    self.assertEqual(secret_data["ini_value"], "test-key-from-ini")
                    break


if __name__ == "__main__":
    # Check if Podman is available
    try:
        result = subprocess.run(
            ["podman", "--version"], capture_output=True, text=True, check=False
        )
        if result.returncode != 0:
            print("ERROR: Podman is not available. AWS integration tests cannot run.")
            sys.exit(1)
    except FileNotFoundError:
        print("ERROR: Podman is not available. AWS integration tests cannot run.")
        sys.exit(1)

    # Check if aws CLI is available
    try:
        result = subprocess.run(
            ["aws", "--version"], capture_output=True, text=True, check=False
        )
        if result.returncode != 0:
            print("ERROR: AWS CLI is not available. AWS integration tests cannot run.")
            sys.exit(1)
    except FileNotFoundError:
        print("ERROR: AWS CLI is not available. AWS integration tests cannot run.")
        sys.exit(1)

    # Run the tests
    unittest.main(verbosity=2)
