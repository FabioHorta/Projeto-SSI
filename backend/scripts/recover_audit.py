"""Explicit contingency recovery. Requires a reviewed audit-writer AUDIT_DATABASE_URL."""
import argparse
import os

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.audit_contingency import AuditContingencyJournal, recover_pending


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--journal', required=True)
    args = parser.parse_args()
    url = os.environ.get('AUDIT_DATABASE_URL')
    if not url:
        parser.error('AUDIT_DATABASE_URL must be supplied explicitly')
    with Session(create_engine(url)) as db:
        count = recover_pending(db, AuditContingencyJournal(args.journal))
    print(f'Recovered {count} unconfirmed audit events. No original operation was retried.')


if __name__ == '__main__':
    main()
