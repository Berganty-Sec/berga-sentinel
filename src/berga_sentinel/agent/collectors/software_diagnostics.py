"""Strict anonymous per-source coverage. No names, versions, subkeys or paths from entries."""
from ..models import ERROR_CODES

COUNTERS = ('keys_seen', 'selected_entries', 'filtered_entries', 'version_present',
            'version_missing', 'version_null', 'version_blank', 'version_invalid_type', 'unreadable_entries')
SOURCE_VIEWS = {'hklm_uninstall_64': 'Registry64', 'hklm_uninstall_32': 'Registry32'}


def validate_sources(sources):
    if not isinstance(sources, list) or len(sources) != 2:
        raise ValueError('Expected both registry view diagnostics')
    seen = set()
    expected = set(COUNTERS) | {'source_id', 'registry_view', 'status', 'error', 'limit_reached'}
    for source in sources:
        if not isinstance(source, dict) or set(source) != expected:
            raise ValueError('Unexpected source diagnostics')
        name = source['source_id']
        if not isinstance(name, str) or name not in SOURCE_VIEWS or name in seen or source['registry_view'] != SOURCE_VIEWS[name]:
            raise ValueError('Unexpected source/view')
        seen.add(name)
        if source['status'] not in {'ok', 'not_available', 'not_applicable', 'collection_failed'}:
            raise ValueError('Unexpected source status')
        if source['error'] is not None and (not isinstance(source['error'], str) or source['error'] not in ERROR_CODES):
            raise ValueError('Unsanitized source error')
        if (source['status'] == 'collection_failed') != (source['error'] is not None):
            raise ValueError('Invalid source failure')
        if type(source['limit_reached']) is not bool:
            raise ValueError('Invalid source limit flag')
        if any(type(source[key]) is not int or not 0 <= source[key] <= 4097 for key in COUNTERS):
            raise ValueError('Invalid source count')
        if source['status'] == 'ok' and (source['unreadable_entries'] or source['limit_reached']):
            raise ValueError('Incomplete source declared OK')
        if source['status'] in {'not_available', 'not_applicable'} and (
                any(source[key] for key in COUNTERS) or source['limit_reached']):
            raise ValueError('Unavailable source cannot contain counts')
        if source['status'] == 'ok' and source['keys_seen'] != source['selected_entries'] + source['filtered_entries']:
            raise ValueError('Invalid enumerated key count')
        if source['status'] != 'collection_failed' and source['selected_entries'] != sum(source[key] for key in
                ('version_present', 'version_missing', 'version_null', 'version_blank', 'version_invalid_type')):
            raise ValueError('Invalid version counts')
    return sources
