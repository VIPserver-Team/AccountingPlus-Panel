"""Reclaim only secrets created by a failed local customer transaction."""
class SecretWrites:
    def __init__(self, store):
        self.store, self.refs, self.committed = store, [], False

    def __enter__(self):
        return self

    def put(self, value):
        ref = self.store.put(value)
        self.refs.append(ref)
        return ref

    def commit(self):
        self.committed = True

    def __exit__(self, *_):
        if not self.committed:
            for ref in self.refs:
                self.store.delete(ref)
