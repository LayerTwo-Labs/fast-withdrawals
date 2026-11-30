# /// script
# requires-python = ">=3.11"
# dependencies = ["botocore==1.38.46"]
# ///
"""Writes the RDS IAM auth token botocore makes for rds.rs's test inputs, to
aws/testdata/rds_token.txt: an independent implementation of the token.

    uv run aws/scripts/rds_token_vector.py   (from rust/)
"""

import datetime
import pathlib
from unittest import mock

import botocore.auth
import botocore.session

TIME = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)

session = botocore.session.get_session()
session.set_credentials("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
client = session.create_client("rds", region_name="us-east-1")

class PinnedDatetime(datetime.datetime):
    @classmethod
    def utcnow(cls):
        return TIME.replace(tzinfo=None)


# botocore.auth signs at datetime.datetime.utcnow(); pin it.
with mock.patch.object(botocore.auth.datetime, "datetime", PinnedDatetime):
    token = client.generate_db_auth_token(
        DBHostname="prod-instance.us-east-1.rds.amazonaws.com",
        Port=5432,
        DBUsername="fastwithdraw-api",
        Region="us-east-1",
    )

out = pathlib.Path(__file__).parent.parent / "testdata" / "rds_token.txt"
out.parent.mkdir(exist_ok=True)
out.write_text(token + "\n")
print(token)
