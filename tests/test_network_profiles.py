import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from network_profiles import PROFILES, UnknownProfileError, legacy_nic_string, resolve_profile


class ResolveProfileTests(unittest.TestCase):
    def test_resolves_named_profiles(self):
        self.assertEqual(resolve_profile("air-gapped").nic_mode, "none")
        self.assertEqual(resolve_profile("isolated-intnet").nic_mode, "intnet")
        self.assertEqual(resolve_profile("simulated-internet").nic_mode, "intnet")
        self.assertEqual(resolve_profile("monitored-nat").nic_mode, "nat")

    def test_simulated_internet_is_low_risk_no_capture(self):
        profile = resolve_profile("simulated-internet")
        self.assertEqual(profile.risk, "low")
        self.assertFalse(profile.requires_capture)

    def test_resolves_legacy_aliases(self):
        self.assertEqual(resolve_profile("isolated").name, "isolated-intnet")
        self.assertEqual(resolve_profile("nat").name, "monitored-nat")
        self.assertEqual(resolve_profile("none").name, "air-gapped")

    def test_unknown_profile_raises(self):
        with self.assertRaises(UnknownProfileError):
            resolve_profile("totally-made-up")

    def test_only_monitored_nat_requires_capture(self):
        for name, profile in PROFILES.items():
            expected = name == "monitored-nat"
            self.assertEqual(profile.requires_capture, expected, name)

    def test_high_risk_is_exactly_monitored_nat(self):
        high_risk = {name for name, p in PROFILES.items() if p.risk == "high"}
        self.assertEqual(high_risk, {"monitored-nat"})


class LegacyNicStringTests(unittest.TestCase):
    def test_round_trips_to_create_plan_vocabulary(self):
        self.assertEqual(legacy_nic_string(resolve_profile("air-gapped")), "none")
        self.assertEqual(legacy_nic_string(resolve_profile("isolated-intnet")), "isolated")
        self.assertEqual(legacy_nic_string(resolve_profile("monitored-nat")), "nat")


class CreateArgparseChoicesTests(unittest.TestCase):
    """Regression test: the `create --network` choices list must be derived
    from network_profiles, not hand-maintained, so adding a profile here
    can never silently leave it unselectable on the CLI again."""

    def test_every_profile_and_alias_is_a_valid_create_choice(self):
        import lab as lab_module
        parser = lab_module.build_parser()
        create_action = next(
            a for a in parser._subparsers._group_actions[0].choices["create"]._actions
            if a.dest == "network"
        )
        expected = set(PROFILES) | set(lab_module.network_profiles.LEGACY_ALIASES)
        self.assertEqual(set(create_action.choices), expected)


if __name__ == "__main__":
    unittest.main()
