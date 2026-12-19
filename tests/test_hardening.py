import random
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hardening import (
    VBOX_OUI, build_cpuid_hypervisor_hide_command, build_dmi_commands,
    build_disk_model_command, build_hardening_plan, build_mac_command,
    describe_hardening_gaps, random_non_vbox_mac,
)


class RandomNonVboxMacTests(unittest.TestCase):
    def test_never_starts_with_vbox_oui(self):
        rng = random.Random(0)
        for _ in range(200):
            mac = random_non_vbox_mac(rng)
            self.assertNotEqual(mac[:6], VBOX_OUI)

    def test_is_locally_administered_unicast(self):
        rng = random.Random(1)
        mac = random_non_vbox_mac(rng)
        first_byte = int(mac[:2], 16)
        self.assertEqual(first_byte & 0x01, 0)  # unicast: LSB of first octet clear
        self.assertEqual(first_byte & 0x02, 0x02)  # locally administered bit set

    def test_is_valid_hex_mac_format(self):
        rng = random.Random(2)
        mac = random_non_vbox_mac(rng)
        self.assertEqual(len(mac), 12)
        int(mac, 16)  # raises if not valid hex


class BuildDmiCommandsTests(unittest.TestCase):
    def test_builds_one_command_per_field(self):
        commands = build_dmi_commands("SL-test", {"DmiBIOSVendor": "Acme"})
        self.assertEqual(commands, [["setextradata", "SL-test",
                                      "VBoxInternal/Devices/pcbios/0/Config/DmiBIOSVendor", "Acme"]])

    def test_default_dmi_has_no_virtualbox_strings(self):
        commands = build_dmi_commands("SL-test")
        for command in commands:
            value = command[-1]
            self.assertNotIn("VirtualBox", value)
            self.assertNotIn("Oracle", value)


class BuildDiskModelCommandTests(unittest.TestCase):
    def test_command_shape(self):
        command = build_disk_model_command("SL-test", "FAKE-MODEL-1")
        self.assertEqual(command, [
            "setextradata", "SL-test",
            "VBoxInternal/Devices/piix3ide/0/Config/PrimaryMaster/ModelNumber", "FAKE-MODEL-1",
        ])


class BuildMacCommandTests(unittest.TestCase):
    def test_uses_explicit_mac_when_given(self):
        command, mac = build_mac_command("SL-test", "AABBCCDDEEFF")
        self.assertEqual(mac, "AABBCCDDEEFF")
        self.assertEqual(command, ["modifyvm", "SL-test", "--macaddress1", "AABBCCDDEEFF"])

    def test_generates_mac_when_omitted(self):
        _, mac = build_mac_command("SL-test")
        self.assertNotEqual(mac[:6], VBOX_OUI)


class BuildHardeningPlanTests(unittest.TestCase):
    def test_plan_includes_mac_dmi_disk_and_paravirt(self):
        plan, mac = build_hardening_plan("SL-test")
        joined = [" ".join(c) for c in plan]
        self.assertTrue(any(c[0] == "modifyvm" and "--macaddress1" in c for c in plan))
        self.assertTrue(any("DmiBIOSVendor" in line for line in joined))
        self.assertTrue(any("ModelNumber" in line for line in joined))
        self.assertTrue(any("--paravirtprovider" in line for line in joined))
        self.assertNotEqual(mac[:6], VBOX_OUI)

    def test_every_command_targets_the_named_vm(self):
        plan, _ = build_hardening_plan("SL-my-vm")
        for command in plan:
            self.assertIn("SL-my-vm", command)

    def test_paravirt_none_is_plumbed_through(self):
        plan, _ = build_hardening_plan("SL-test", paravirtprovider="none")
        self.assertIn(["modifyvm", "SL-test", "--paravirtprovider", "none"], plan)

    def test_default_paravirt_is_none_hides_hypervisor_bit(self):
        # Audit fix: default must hide the CPUID hypervisor tell, not
        # leave paravirtprovider=minimal.
        plan, _ = build_hardening_plan("SL-test")
        self.assertIn(["modifyvm", "SL-test", "--paravirtprovider", "none"], plan)


class BuildCpuidHypervisorHideCommandTests(unittest.TestCase):
    def test_command_shape(self):
        command = build_cpuid_hypervisor_hide_command("SL-test")
        self.assertEqual(command, ["modifyvm", "SL-test", "--paravirtprovider", "none"])


class DescribeHardeningGapsTests(unittest.TestCase):
    def test_returns_non_empty_list_of_strings(self):
        gaps = describe_hardening_gaps()
        self.assertGreaterEqual(len(gaps), 3)
        for gap in gaps:
            self.assertIsInstance(gap, str)
            self.assertGreater(len(gap), 10)

    def test_mentions_guest_additions_and_acpi(self):
        gaps = " ".join(describe_hardening_gaps())
        self.assertIn("Guest Additions", gaps)
        self.assertIn("ACPI", gaps)


if __name__ == "__main__":
    unittest.main()
