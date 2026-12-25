"""Browser contact admission against conditional Plane reads and writes."""
import base64
import hashlib
import time
from types import SimpleNamespace

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure import plane_journal
from acl_service.infrastructure.contact_journal import ContactDocument, contact_digest, LIMITS
from acl_service.infrastructure.issuer_credentials import _accounts


def _check_document(row, owner, kind):
    try:
        if type(row['revision']) is not int:
            raise ValueError()
        if row['revision'] == 0:
            if any(row[k] is not None for k in ('nonce', 'document', 'checkpoint')):
                raise ValueError()
            return
        document = ContactDocument(row['revision'], base64.b64decode(row['nonce'], validate=True),
                                   base64.b64decode(row['document'], validate=True))
        if contact_digest(row['tenant'], row['source'], owner, kind, document).hex() != row['checkpoint']:
            raise ValueError()
    except (ValueError, TypeError, KeyError):
        raise HistoryConflict('Invalid contact checkpoint') from None


class PlaneContacts:
    clock = staticmethod(time.time)

    def __init__(self, browser):
        self.browser = browser
        self.tenant = str(browser.tenant)
        self.store = SimpleNamespace(source=browser.source)

    def _verify(self, accounts, owner, at, **operation):
        from contact_source import ContactSource
        return ContactSource._verify(self, None, owner, at, run_actors=accounts,
                                     run_trust=self.browser.trust, **operation)

    def _open(self, tenant, reader, owner, kind, at, cancel):
        from statement_source import encoded
        browser = self.browser
        if (tenant != self.tenant or reader != browser.principal or kind not in LIMITS
                or (kind == 'vault' and owner != reader)):
            raise AdmissionRejected('Contact authority refused')
        context = dict(tenant=tenant, source=browser.source, evaluatedAt=at)
        selector = dict(principal=owner, kind=kind)
        cancel()
        browser.guard(at)
        row = plane_journal.request('contacts/read', context, **selector)
        if row['authorityDigest'] != browser.authority_digest:
            raise HistoryConflict('Contact authority changed')
        _check_document(row, owner, kind)
        accounts, _ = _accounts(row.get('accounts'))
        head = self._verify(accounts, reader, at, action='read')
        if head['currentKey'] != browser.current_key:
            raise AdmissionRejected('Contact authority refused')
        if reader != owner:
            head = self._verify(accounts, owner, at, action='read')
        fence = hashlib.sha256(encoded(['s3rch-contact-authority-v1', tenant, browser.source,
                                        browser.authority_digest, browser.trust])).hexdigest()

        def commit(**values):
            cancel()
            browser.guard(at)
            saved = plane_journal.request('contacts/commit', context, **selector,
                authorityDigest=browser.authority_digest, expectedRevision=row['revision'],
                expectedCheckpoint=row['checkpoint'], **values)
            cancel()
            browser.guard(at)
            if saved['authorityDigest'] != browser.authority_digest:
                raise HistoryConflict('Contact authority changed')
            return saved

        return row, accounts, head, fence, commit

    def configuration(self, tenant, reader, at, cancel):
        self.read(tenant, reader, reader, 'descriptor', at, cancel)
        return dict(at=at, tenant=tenant, source=self.browser.source, principal=reader,
                    currentKey=self.browser.current_key, trust=self.browser.trust)

    def read(self, tenant, reader, owner, kind, at, cancel):
        row, _, head, fence, commit = self._open(tenant, reader, owner, kind, at, cancel)
        saved = commit()
        if any(saved[k] != row[k] for k in ('revision', 'checkpoint')):
            raise HistoryConflict('Contact document changed')
        return dict(at=at, owner=owner, kind=kind, head=head, fence=fence,
                    revision=row['revision'], payload=row['document'])

    def write(self, tenant, writer, owner, kind, at, revision, payload, signature, fence, cancel):
        if writer != owner:
            raise AdmissionRejected('Contact owner required')
        row, accounts, _, current, commit = self._open(tenant, writer, owner, kind, at, cancel)
        if revision != row['revision'] or fence != current:
            raise HistoryConflict('Contact authority changed')
        document = base64.b64encode(payload).decode()
        self._verify(accounts, owner, at, action='write', kind=kind, revision=revision,
                     payload=document, signature=signature, fence=fence)
        saved = commit(document=document)
        if saved['revision'] != revision + (document != row['document']):
            raise HistoryConflict('Contact revision changed')
        return dict(at=at, revision=saved['revision'], digest=hashlib.sha256(payload).hexdigest())
