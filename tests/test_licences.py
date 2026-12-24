import os
import tempfile
import unittest

from attest.checks.licences import declared_licence, detect_repo_licence

MIT = """MIT License

Copyright (c) 2026 Someone

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction.
"""

GPL = """GNU GENERAL PUBLIC LICENSE
Version 3, 29 June 2007

Copyright (C) 2007 Free Software Foundation, Inc.
"""


class LicenceDetectionTests(unittest.TestCase):
    def _repo(self, name, text):
        root = tempfile.mkdtemp()
        with open(os.path.join(root, name), "w", encoding="utf-8") as fh:
            fh.write(text)
        return root

    def test_mit(self):
        root = self._repo("LICENSE", MIT)
        self.assertEqual(detect_repo_licence(root)[0], "MIT")

    def test_gpl3(self):
        root = self._repo("COPYING", GPL)
        self.assertEqual(detect_repo_licence(root)[0], "GPL-3.0")

    def test_missing(self):
        root = tempfile.mkdtemp()
        self.assertIsNone(detect_repo_licence(root)[0])

    def test_declared_from_package_json(self):
        root = tempfile.mkdtemp()
        with open(os.path.join(root, "package.json"), "w", encoding="utf-8") as fh:
            fh.write('{"name":"x","license":"AGPL-3.0"}')
        self.assertEqual(declared_licence(root), "AGPL-3.0")


if __name__ == "__main__":
    unittest.main()
