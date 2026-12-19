import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

spec = importlib.util.spec_from_file_location('publication', Path(__file__).resolve().parents[1] / 'scripts/publish_container.py')
publication = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publication)
REVISION = 'a' * 40
IMAGE = 'sha256:' + 'b' * 64
QUALIFIED_TAG = f'sha-{REVISION}-12-2'


def test_qualified_tag_is_the_only_publication_target():
    plan = publication.publication_plan(REVISION, IMAGE, qualified_tag=QUALIFIED_TAG)
    assert plan['targets'] == [f'ghcr.io/hyperme-sh/acl-service/runtime:{QUALIFIED_TAG}']


@pytest.mark.parametrize('qualified_tag', [None, 'sha-' + 'c' * 40 + '-1-1', 'sha-' + REVISION + '-0-1',
                                           'latest', 'test', '../escape'])
def test_invalid_qualified_tags_fail(qualified_tag):
    with pytest.raises(ValueError):
        publication.publication_plan(REVISION, IMAGE, qualified_tag=qualified_tag or '')


@pytest.mark.parametrize('change', [None, 'id', 'revision', 'push', 'remote'])
def test_publish_checks_identity_and_cleans_local_tag(change):
    calls = []
    def run(args, **kwargs):
        calls.append(args)
        if args[1:3] == ['image', 'inspect']:
            target = args[-1]
            if change == 'remote' and target != IMAGE:
                return SimpleNamespace(stdout=json.dumps([{'Id': 'wrong'}]))
            return SimpleNamespace(stdout=json.dumps([{'Id': IMAGE if change != 'id' else 'wrong',
                'Config': {'Labels': {'org.opencontainers.image.revision': REVISION if change != 'revision' else 'wrong'}}}]))
        if args[1:3] == ['manifest', 'inspect']:
            return SimpleNamespace(returncode=1, stderr=f'no such manifest: {args[-1]}')
        if args[1] == 'push' and change == 'push': raise RuntimeError('push refused')
    plan = publication.publication_plan(REVISION, IMAGE, qualified_tag=QUALIFIED_TAG)
    if change:
        with pytest.raises((ValueError, RuntimeError)): publication.publish(plan, run)
    else: publication.publish(plan, run)
    if change in ('id', 'revision'):
        assert len(calls) == 1
    else:
        assert calls[1] == ['docker', 'manifest', 'inspect', plan['targets'][0]]
        assert ['docker', 'tag', IMAGE, plan['targets'][0]] in calls
        assert calls[-1] == ['docker', 'image', 'rm', plan['targets'][0]]