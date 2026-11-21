# PR 36930 btcsignals disconnect on signal destroy

## Ofsky class

Ofsky 2 — An object outliving what it points to.

Rule: Whatever an object touches in its destructor or its callbacks it must own or keep alive.

Source: [IPC stability patterns (Ofsky taxonomy)](file:///Users/bitnode/nervana21/reports/ipc-stability-patterns.md)

Manifestation in this delta (house / newspaper story):

The `signal` is the newspaper office.

A `connection` is a subscription card.

The callback and its captures are the subscriber house.

A card outlives the office.

Without destructor cancel the card stays stamped active.

Without destructor cancel the idle house stays standing behind that card.

## In one breath

Closing the newspaper office now cancels every subscription card on the route list.

A surviving card drops the idle subscriber house and reads cancelled.

## What the author is solving

Follow-up to #36011.

#36011 made cancel-from-the-card (`disconnect()`) release the house.

Closing the office still left active cards and standing houses.

The author noted that hole in the #36011 review thread.

This PR closes that hole in `~signal`.

## What to notice in the commits

`~signal` walks `m_connections` and builds a temporary subscription card per holder.

That temporary calls `disconnect()` so shared liveness goes null.

Empty slots stay in the vector until a later `connect()` garbage-collects them.

`callback_destruction` scenario C keeps `conn2` outside the office scope.

After `sig2` dies, `weak2` must expire and `conn2.connected()` must be false.

Idle case only: no delivery person is on the porch here.

Review note: a house destructor that calls `connect()` on the same office could reshape `m_connections` during the loop.

The author kept the simple range-for after considering erasing holders first.
