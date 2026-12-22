import unittest
from overlay import ACL_RUNTIME, render


class Overlay(unittest.TestCase):
    def test_owner(self):
        image = ACL_RUNTIME + ":v1.2.3"
        self.assertEqual(render(image)["services"]["acl-service"]["image"], image)

    def test_reject_other_sources(self):
        for image in (
            "other:v1.2.3",
            ACL_RUNTIME + ":latest",
            ACL_RUNTIME + ":v1.0.0-rc1",
        ):
            with self.assertRaises(ValueError):
                render(image)
