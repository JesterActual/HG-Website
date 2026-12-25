"""Pure inspection-text tests; no Docker, network, or database execution."""
import unittest

from verify_local_builder import is_local_default_builder


SOCKET = "unix:///var/run/docker.sock"
VALID = """Name:          default
Driver:        docker

Nodes:
Name:          default
Endpoint:      default
Status:        running
BuildKit version: v0.35.2
Platforms:     linux/amd64
Devices:
  Name:        docker.com/gpu=webgpu
  Automatically allowed: false
"""


class BuilderMetadataTests(unittest.TestCase):
    def test_actual_docker_desktop_style_output(self):
        self.assertTrue(is_local_default_builder(VALID, SOCKET))

    def test_exact_socket_endpoint(self):
        self.assertTrue(is_local_default_builder(
            VALID.replace("Endpoint:      default", "Endpoint:      " + SOCKET), SOCKET))

    def test_remote_builder_driver_rejected(self):
        self.assertFalse(is_local_default_builder(
            VALID.replace("Driver:        docker", "Driver:        remote"), SOCKET))

    def test_docker_container_driver_rejected(self):
        self.assertFalse(is_local_default_builder(
            VALID.replace("Driver:        docker", "Driver:        docker-container"), SOCKET))

    def test_remote_endpoint_rejected(self):
        self.assertFalse(is_local_default_builder(
            VALID.replace("Endpoint:      default", "Endpoint:      tcp://example.invalid:2375"), SOCKET))

    def test_wrong_local_socket_rejected(self):
        self.assertFalse(is_local_default_builder(
            VALID.replace("Endpoint:      default", "Endpoint:      unix:///tmp/other.sock"), SOCKET))

    def test_non_running_node_rejected(self):
        self.assertFalse(is_local_default_builder(
            VALID.replace("Status:        running", "Status:        inactive"), SOCKET))

    def test_multiple_nodes_rejected(self):
        self.assertFalse(is_local_default_builder(VALID + """
Name:          remote-node
Endpoint:      tcp://example.invalid:2375
Status:        running
""", SOCKET))

    def test_missing_or_duplicate_metadata_rejected(self):
        self.assertFalse(is_local_default_builder(
            VALID.replace("Status:        running", ""), SOCKET))
        self.assertFalse(is_local_default_builder(
            VALID.replace("Driver:        docker", "Driver:        docker\nDriver: remote"), SOCKET))
        self.assertFalse(is_local_default_builder(VALID + "\nNodes:\n", SOCKET))

    def test_wrong_builder_name_and_non_unix_context_rejected(self):
        self.assertFalse(is_local_default_builder(
            VALID.replace("Name:          default", "Name:          other", 1), SOCKET))
        self.assertFalse(is_local_default_builder(VALID, "tcp://example.invalid:2375"))
        self.assertFalse(is_local_default_builder(VALID, "unix:///"))

    def test_unrecognized_inspection_rejected(self):
        self.assertFalse(is_local_default_builder("", SOCKET))
        self.assertFalse(is_local_default_builder("inspection unavailable", SOCKET))


if __name__ == "__main__":
    unittest.main()
