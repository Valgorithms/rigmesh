<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tunnel;

use InvalidArgumentException;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\ConnectorInterface;
use React\Socket\SocketServer;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SecureSession;
use Valgorithms\Rigmesh\Security\SessionHandshake;
use Valgorithms\Rigmesh\Security\TrustStore;

/**
 * @deprecated Use Valgorithms\Rigmesh\Network\NetworkClient from components/rigmesh-network.
 *
 * Loopback TCP port forwarder that dials a paired peer's TunnelServer over a mutually authenticated
 * X25519+Ed25519 AEAD session. Listeners bind 127.0.0.1 only.
 */
final class TunnelClient
{
    public const int MAX_CHUNK_BYTES = 65_536;
    private const int MAX_EARLY_BUFFER_BYTES = 262_144;
    private const string LOOPBACK = '127.0.0.1';

    private readonly LoopInterface $loop;
    private readonly ConnectorInterface $connector;
    private readonly FrameCodec $codec;
    /**
     * @var array<string, array{
     *   id: string,
     *   address: string,
     *   peer_uri: string,
     *   local_port: int,
     *   remote_port: int,
     *   server: SocketServer,
     *   sockets: array<int, ConnectionInterface>
     * }>
     */
    private array $forwards = [];

    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        ?LoopInterface $loop = null,
        ?ConnectorInterface $connector = null,
        ?FrameCodec $codec = null,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->connector = $connector ?? new Connector(['dns' => false, 'timeout' => 5.0], $this->loop);
        $this->codec = $codec ?? new FrameCodec();
    }

    /**
     * @return array{id: string, address: string, local_port: int, remote_port: int}
     */
    public function openForward(string $peerUri, int $localPort, int $remotePort, string $bindHost = self::LOOPBACK): array
    {
        if ($bindHost !== self::LOOPBACK) {
            throw new InvalidArgumentException('Tunnel listeners must bind 127.0.0.1 (loopback only).');
        }
        if ($localPort < 0 || $localPort > 65535) {
            throw new InvalidArgumentException('Local tunnel port must be 0-65535.');
        }
        if ($remotePort < 1024 || $remotePort > 65535) {
            throw new InvalidArgumentException('Remote tunnel port must be 1024-65535.');
        }
        $normalizedUri = str_contains($peerUri, '://') ? $peerUri : 'tcp://' . $peerUri;
        $id = 'tun-' . bin2hex(random_bytes(8));

        $server = new SocketServer(self::LOOPBACK . ':' . $localPort, [], $this->loop);
        $address = (string) $server->getAddress();
        $boundPort = (int) parse_url($address, PHP_URL_PORT);

        $this->forwards[$id] = [
            'id' => $id,
            'address' => $address,
            'peer_uri' => $normalizedUri,
            'local_port' => $boundPort,
            'remote_port' => $remotePort,
            'server' => $server,
            'sockets' => [],
        ];

        $server->on('connection', function (ConnectionInterface $local) use ($id, $normalizedUri, $remotePort): void {
            $this->proxyConnection($id, $local, $normalizedUri, $remotePort);
        });

        return [
            'id' => $id,
            'address' => $address,
            'local_port' => $boundPort,
            'remote_port' => $remotePort,
        ];
    }

    public function closeForward(string $id): bool
    {
        if (!isset($this->forwards[$id])) {
            return false;
        }
        $entry = $this->forwards[$id];
        unset($this->forwards[$id]);
        $entry['server']->close();
        foreach ($entry['sockets'] as $socket) {
            $socket->close();
        }

        return true;
    }

    public function closeAll(): void
    {
        foreach (array_keys($this->forwards) as $id) {
            $this->closeForward($id);
        }
    }

    /**
     * @return list<array{id: string, address: string, peer_uri: string, local_port: int, remote_port: int, active_connections: int}>
     */
    public function forwards(): array
    {
        $out = [];
        foreach ($this->forwards as $entry) {
            $out[] = [
                'id' => $entry['id'],
                'address' => $entry['address'],
                'peer_uri' => $entry['peer_uri'],
                'local_port' => $entry['local_port'],
                'remote_port' => $entry['remote_port'],
                'active_connections' => count($entry['sockets']),
            ];
        }

        return $out;
    }

    private function proxyConnection(string $id, ConnectionInterface $local, string $peerUri, int $remotePort): void
    {
        if (!isset($this->forwards[$id])) {
            $local->close();

            return;
        }

        $localId = spl_object_id($local);
        $this->forwards[$id]['sockets'][$localId] = $local;

        $early = '';
        $localEof = false;
        $ready = false;
        $closed = false;
        /** @var ConnectionInterface|null $remote */
        $remote = null;
        /** @var SecureSession|null $session */
        $session = null;

        $cleanup = function () use (&$closed, $id, $localId, $local, &$remote): void {
            if ($closed) {
                return;
            }
            $closed = true;
            if (isset($this->forwards[$id])) {
                unset($this->forwards[$id]['sockets'][$localId]);
                if ($remote !== null) {
                    unset($this->forwards[$id]['sockets'][spl_object_id($remote)]);
                }
            }
            $remote?->close();
            $remote = null;
            $local->close();
        };

        $sendEncrypted = function (Frame $inner) use (&$remote, &$session): void {
            if ($remote === null || $session === null) {
                return;
            }
            $wire = $this->codec->encode($inner);
            $remote->write($this->codec->encode(new Frame(['op' => 'aead'], $session->encrypt($wire))));
        };

        // Buffer early bytes immediately so callers that write upon connect do not race the handshake.
        $local->on('data', static function (string $chunk) use (&$closed, &$ready, &$early, $sendEncrypted, $cleanup): void {
            if ($closed || $chunk === '') {
                return;
            }
            if ($ready) {
                foreach (str_split($chunk, self::MAX_CHUNK_BYTES) as $piece) {
                    $sendEncrypted(new Frame(['op' => 'tunnel.data'], $piece));
                }

                return;
            }
            if (strlen($early) + strlen($chunk) > self::MAX_EARLY_BUFFER_BYTES) {
                $cleanup();

                return;
            }
            $early .= $chunk;
        });
        $local->on('end', static function () use (&$closed, &$ready, &$localEof, $sendEncrypted): void {
            $localEof = true;
            if (!$closed && $ready) {
                $sendEncrypted(new Frame(['op' => 'tunnel.eof']));
            }
        });
        $local->on('close', $cleanup);
        $local->on('error', $cleanup);

        $this->connector->connect($peerUri)->then(
            function (ConnectionInterface $conn) use (
                $id,
                $local,
                $remotePort,
                &$remote,
                &$session,
                &$early,
                &$localEof,
                &$ready,
                &$closed,
                $sendEncrypted,
                $cleanup,
            ): void {
                if ($closed || !isset($this->forwards[$id])) {
                    $conn->close();

                    return;
                }
                $remote = $conn;
                $this->forwards[$id]['sockets'][spl_object_id($conn)] = $conn;

                $buffer = '';
                $handshake = new SessionHandshake($this->identity, $this->trustStore, isServer: false);

                $conn->on('close', $cleanup);
                $conn->on('error', $cleanup);
                $conn->on('data', function (string $chunk) use (
                    $conn,
                    $local,
                    $remotePort,
                    &$buffer,
                    $handshake,
                    &$session,
                    &$early,
                    &$localEof,
                    &$ready,
                    &$closed,
                    $sendEncrypted,
                    $cleanup,
                ): void {
                    if ($closed) {
                        return;
                    }
                    $buffer .= $chunk;
                    try {
                        $frames = $this->codec->drain($buffer);
                    } catch (Throwable) {
                        $cleanup();

                        return;
                    }

                    foreach ($frames as $frame) {
                        if ($closed) {
                            return;
                        }
                        if ($session === null) {
                            if (($frame->header['op'] ?? '') !== 'handshake_hello') {
                                $cleanup();

                                return;
                            }
                            try {
                                $session = $handshake->complete($frame->header);
                                $sendEncrypted(new Frame(['op' => 'tunnel.open', 'target_port' => $remotePort]));
                            } catch (Throwable) {
                                $cleanup();

                                return;
                            }
                            continue;
                        }

                        if (($frame->header['op'] ?? '') !== 'aead') {
                            $cleanup();

                            return;
                        }
                        try {
                            $inner = $this->codec->decodeSingle($session->decrypt($frame->payload));
                        } catch (Throwable) {
                            $cleanup();

                            return;
                        }

                        $op = (string) ($inner->header['op'] ?? '');
                        if (!$ready) {
                            if ($op !== 'tunnel.ready') {
                                $cleanup();

                                return;
                            }
                            $ready = true;
                            if ($early !== '') {
                                foreach (str_split($early, self::MAX_CHUNK_BYTES) as $piece) {
                                    $sendEncrypted(new Frame(['op' => 'tunnel.data'], $piece));
                                }
                                $early = '';
                            }
                            if ($localEof) {
                                $sendEncrypted(new Frame(['op' => 'tunnel.eof']));
                            }
                            continue;
                        }

                        if ($op === 'tunnel.data') {
                            if ($inner->payload !== '') {
                                $local->write($inner->payload);
                            }
                        } elseif ($op === 'tunnel.eof') {
                            $local->end();
                            $conn->end();

                            return;
                        } else {
                            $cleanup();

                            return;
                        }
                    }
                });

                $conn->write($this->codec->encode(new Frame(['op' => 'handshake_hello', ...$handshake->createHello()])));
            },
            $cleanup,
        );
    }
}
