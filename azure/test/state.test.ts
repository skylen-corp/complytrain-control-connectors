import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { ConnectorState, type PendingSet } from '../src/state.ts';
import { ReplayHandler } from './support/replay.ts';
import { replayedClients, table } from './support/setup.ts';

function state(handler: ReplayHandler): ConnectorState {
    return new ConnectorState(replayedClients(handler).state);
}

const lease = (holder: string, expiresAt: number, rerun = false, etag?: string) => table.entity('connector', 'lease', { holder, expiresAt, rerun }, etag);

describe('state: the worker lease', () => {
    it('is taken by creating it when nobody holds one', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetEntity', table.notFound()).reply('InsertEntity', table.inserted());
        const until = Date.now() + 60_000;

        // Act
        const taken = await state(handler).acquireLease('run-1', until);

        // Assert
        assert.equal(taken, true);
        const insert = handler.calls('InsertEntity')[0]!;
        assert.equal(insert.url.pathname, '/connectorstate');
        assert.deepEqual({ ...insert.json, 'expiresAt@odata.type': undefined }, {
            PartitionKey: 'connector', RowKey: 'lease', holder: 'run-1', expiresAt: until, rerun: false, 'expiresAt@odata.type': undefined
        });
        assert.deepEqual(handler.unused(), {});
    });

    it('is not taken while another run holds it', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetEntity', lease('run-1', Date.now() + 60_000));

        // Act
        const taken = await state(handler).acquireLease('run-2', Date.now() + 60_000);

        // Assert
        assert.equal(taken, false);
        assert.equal(handler.calls('UpdateEntity').length, 0);
    });

    it('is taken over once expired, only if nobody changed it since it was read', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('GetEntity', lease('run-1', Date.now() - 1000, false, 'W/"0x1"'))
            .reply('UpdateEntity', table.updated());

        // Act
        const taken = await state(handler).acquireLease('run-2', Date.now() + 60_000);

        // Assert
        assert.equal(taken, true);
        const update = handler.calls('UpdateEntity')[0]!;
        assert.equal(update.headers['if-match'], 'W/"0x1"');
        assert.equal(update.json?.['holder'], 'run-2');
    });

    it('loses a race to a run that created it between the read and the write, and looks again', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('GetEntity', table.notFound(), lease('run-1', Date.now() + 60_000))
            .reply('InsertEntity', table.exists());

        // Act
        const taken = await state(handler).acquireLease('run-2', Date.now() + 60_000);

        // Assert
        assert.equal(taken, false);
        assert.deepEqual(handler.unused(), {});
    });

    it('carries a rerun request to the holder, who keeps the lease and clears the request on release', async () => {
        // Arrange
        const until = Date.now() + 60_000;
        const handler = new ReplayHandler()
            .reply('GetEntity', lease('run-1', until, false, 'W/"0x1"'), lease('run-1', until, true, 'W/"0x2"'))
            .reply('UpdateEntity', table.updated(), table.updated());
        const connectorState = state(handler);

        // Act
        const asked = await connectorState.requestRerun();
        const released = await connectorState.releaseLease('run-1');

        // Assert
        assert.equal(asked, true);
        assert.equal(released, 'rerun');
        const [ask, clear] = handler.calls('UpdateEntity');
        assert.equal(ask?.json?.['rerun'], true);
        assert.equal(clear?.json?.['rerun'], false);
        assert.equal(clear?.headers['if-match'], 'W/"0x2"');
    });

    it('answers that nobody holds the lease when asked for a rerun after it expired', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetEntity', lease('run-1', Date.now() - 1));

        // Act / Assert
        assert.equal(await state(handler).requestRerun(), false);
    });

    it('is released by deleting it, and read again when a rerun request slipped in first', async () => {
        // Arrange
        const until = Date.now() + 60_000;
        const handler = new ReplayHandler()
            .reply('GetEntity', lease('run-1', until, false, 'W/"0x1"'), lease('run-1', until, true, 'W/"0x2"'))
            .reply('DeleteEntity', table.changed())
            .reply('UpdateEntity', table.updated());

        // Act
        const released = await state(handler).releaseLease('run-1');

        // Assert
        assert.equal(released, 'rerun');
        assert.equal(handler.calls('DeleteEntity')[0]?.headers['if-match'], 'W/"0x1"');
        assert.deepEqual(handler.unused(), {});
    });

    it('has nothing to release once another run took it', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetEntity', lease('run-2', Date.now() + 60_000));

        // Act / Assert
        assert.equal(await state(handler).releaseLease('run-1'), 'released');
        assert.equal(handler.calls('DeleteEntity').length, 0);
    });

    it('is dropped regardless of a rerun request', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('GetEntity', lease('run-1', Date.now() + 60_000, true, 'W/"0x3"'))
            .reply('DeleteEntity', table.deleted());

        // Act
        await state(handler).dropLease('run-1');

        // Assert
        assert.equal(handler.calls('DeleteEntity')[0]?.headers['if-match'], 'W/"0x3"');
    });
});

describe('state: trigger nonces', () => {
    it('claims a nonce once, under its hash, and refuses it the second time', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('InsertEntity', table.inserted(), table.exists());
        const connectorState = state(handler);

        // Act
        const first = await connectorState.claimNonce('n0nce/with#odd?chars', Date.now() + 360_000);
        const again = await connectorState.claimNonce('n0nce/with#odd?chars', Date.now() + 360_000);

        // Assert
        assert.equal(first, true);
        assert.equal(again, false);
        const rowKey = handler.calls('InsertEntity')[0]?.json?.['RowKey'];
        assert.match(String(rowKey), /^[0-9a-f]{64}$/);
        assert.equal(handler.calls('InsertEntity')[0]?.json?.['PartitionKey'], 'nonce');
        assert.equal(handler.calls('InsertEntity')[0]?.json?.['keepUntil@odata.type'], 'Edm.DateTime');
    });

    it('deletes the nonces that can no longer be replayed', async () => {
        // Arrange
        const now = Date.now();
        const handler = new ReplayHandler()
            .reply('QueryEntities', table.query([
                { PartitionKey: 'nonce', RowKey: 'a'.repeat(64), 'odata.etag': 'W/"0x1"', 'keepUntil@odata.type': 'Edm.DateTime', keepUntil: new Date(now - 1000).toISOString() },
                { PartitionKey: 'nonce', RowKey: 'b'.repeat(64), 'odata.etag': 'W/"0x2"', 'keepUntil@odata.type': 'Edm.DateTime', keepUntil: new Date(now - 2000).toISOString() }
            ]))
            .reply('DeleteEntity', table.deleted(), table.notFound());

        // Act
        const deleted = await state(handler).pruneNonces(now);

        // Assert
        assert.equal(deleted, 1);
        assert.equal(handler.calls('QueryEntities')[0]?.url.searchParams.get('$filter'), `PartitionKey eq 'nonce' and keepUntil lt datetime'${new Date(now).toISOString()}'`);
        assert.deepEqual(handler.unused(), {});
    });
});

describe('state: pending re-checks', () => {
    const set = (id: string, expiresInMs: number): PendingSet => ({
        id, recheckRequestIds: [`${id}-recheck`], notBefore: '2026-12-17T10:00:00.000Z', readAfter: '2026-12-17T10:15:00.000Z',
        expiresAt: new Date(Date.now() + expiresInMs).toISOString()
    });
    const row = (value: PendingSet) => {
        const { id, ...rest } = value;
        return { PartitionKey: 'pending-recheck', RowKey: id, value: JSON.stringify(rest) };
    };

    it('keeps one row per set, and deletes the rows ComplyTrain no longer waits for', async () => {
        // Arrange
        const live = set('live', 3_600_000);
        const handler = new ReplayHandler()
            .reply('QueryEntities', table.query([row(live), row(set('expired', -1000))]))
            .reply('DeleteEntity', table.deleted());

        // Act
        const sets = await state(handler).pendingRechecks();

        // Assert
        assert.deepEqual(sets, [live]);
        assert.equal(decodeURIComponent(handler.calls('DeleteEntity')[0]?.url.pathname ?? ''), "/connectorstate(PartitionKey='pending-recheck',RowKey='expired')");
    });

    it('writes only what changed', async () => {
        // Arrange
        const kept = set('kept', 3_600_000);
        const gone = set('gone', 3_600_000);
        const added = set('added', 3_600_000);
        const handler = new ReplayHandler().reply('InsertOrReplaceEntity', table.updated()).reply('DeleteEntity', table.deleted());

        // Act
        await state(handler).savePendingRechecks([kept, added], [kept, gone]);

        // Assert
        assert.equal(handler.calls('InsertOrReplaceEntity').length, 1);
        assert.equal(handler.calls('InsertOrReplaceEntity')[0]?.json?.['RowKey'], 'added');
        assert.equal(decodeURIComponent(handler.calls('DeleteEntity')[0]?.url.pathname ?? ''), "/connectorstate(PartitionKey='pending-recheck',RowKey='gone')");
    });

    it('writes nothing when nothing changed', async () => {
        // Arrange
        const handler = new ReplayHandler();
        const kept = set('kept', 3_600_000);

        // Act
        await state(handler).savePendingRechecks([kept], [kept]);

        // Assert
        assert.equal(handler.requests.length, 0);
    });
});
