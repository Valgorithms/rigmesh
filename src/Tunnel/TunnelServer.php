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
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SecureSession;
use Valgorithms\Rigmesh\Security\SessionHandshake;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;

/**
 * @deprecated Use Valgorithms\Rigmesh\Network\NetworkServer from components/rigmesh-network.
 *
 * Authenticated, encrypted TCP stream tunnel server.
 *
 * Accepts mutual X25519+Ed25519 handshakes from paired peers, verifies CapabilityScope::Control
 * and an explicit local target port allowlist, then relays raw TCP streams to 127.0.0.1:<port>
 * inside AEAD-encrypted RM01 tunnel frames.
 */
final class TunnelServer
{
    public const int MAX_CHUNK_BYTES = 65_536;
    private const int MAX_EARLY_BUFFER_BYTES = 262_144;
    private const string LOOPBACK = '127.0.0.1';

    private readonly LoopInterface $loop;
    private readonly ConnectorInterface $connector;
    private readonly FrameCodec $codec;
    /** @var list<int> */
    private array $allowedTargetPorts = [];
    private ?SocketServer $server = null;
    /** @var array<int, ConnectionInterface> */
    private array $sockets = [];
    private int $active = 0;

    /**
     * @param list<int> $allowedTargetPorts
     */
    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        private readonly SharePolicy $policy,
        array $allowedTargetPorts,
        ?LoopInterface $loop = null,
        ?ConnectorInterface $connector = null,
        ?FrameCodec $codec = null,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->connector = $connector ?? new Connector(['dns' => false, 'timeout' => 5.0], $this->loop);
        $this->codec = $codec ?? new FrameCodec();
        $this->setAllowedTargetPorts($allowedTargetPorts);
    }

    /**
     * @param list<int> $ports
     */
    public function setAllowedTargetPorts(array $ports): void
    {
        $clean = [];
        foreach ($ports as $port) {
            if (!is_int($port) || $port < 1024 || $port > 65535) {
                throw new InvalidArgumentException('Tunnel target ports must be integers from 1024 to 65535.');
            }
            if (!in_array($port, $clean, true)) {
                $clean[] = $port;
            }
        }
        $this->allowedTargetPorts = $clean;
    }

    public function listen(string $uri = '127.0.0.1:0'): string
    {
        if ($this->server !== null) {
            return (string) $this->server->getAddress();
        }
        $server = new SocketServer($uri, [], $this->loop);
        $server->on('connection', function (ConnectionInterface $conn): void {
            $this->handleConnection($conn);
        });
        $this->server = $server;

        return (string) $server->getAddress();
    }

    public function address(): ?string
    {
        return $this->server?->getAddress();
    }

    public function activeConnections(): int
    {
        return $this->active;
    }

    public function close(): void
    {
        if ($this->server !== null) {
            $this->server->close();
            $this->server = null;
        }
        $open = $this->sockets;
        $this->sockets = [];
        foreach ($open as $socket) {
            $socket->close();
        }
    }

    private function handleConnection(ConnectionInterface $conn): void
    {
        $connId = spl_object_id($conn);
        $this->sockets[$connId] = $conn;
        $this->active++;

        $buffer = '';
        $handshake = new SessionHandshake($this->identity, $this->trustStore, isServer: true);
        /** @var SecureSession|null $session */
        $session = null;
        /** @var ConnectionInterface|null $target */
        $target = null;
        $opening = false;
        $ready = false;
        $peerEof = false;
        $early = '';
        $closed = false;

        $cleanup = function () use (&$closed, $connId, $conn, &$target): void {
            if ($closed) {
                return;
            }
            $closed = true;
            $this->active = max(0, $this->active - 1);
            unset($this->sockets[$connId]);
            if ($target !== null) {
                unset($this->sockets[spl_object_id($target)]);
                $target->close();
                $target = null;
            }
            $conn->close();
        };

        $sendEncrypted = function (Frame $inner) use ($conn, &$session): void {
            if ($session === null) {
                return;
            }
            $wire = $this->codec->encode($inner);
            $conn->write($this->codec->encode(new Frame(['op' => 'aead'], $session->encrypt($wire))));
        };

        $sendErrorAndEnd = function (string $message) use ($conn, &$session, $cleanup): void {
            $clean = PrivacySanitizer::sanitizeString($message);
            if ($session !== null) {
                $wire = $this->codec->encode(new Frame(['op' => 'tunnel.error', 'error' => $clean]));
                $conn->end($this->codec->encode(new Frame(['op' => 'aead'], $session->encrypt($wire))));
            } else {
                $conn->end($this->codec->encode(new Frame(['op' => 'handshake_error', 'error' => $clean])));
            }
            $cleanup();
        };

        $conn->on('close', $cleanup);
        $conn->on('error', $cleanup);

        $conn->on('data', function (string $chunk) use (
            $conn,
            &$buffer,
            $handshake,
            &$session,
            &$target,
            &$opening,
            &$ready,
            &$peerEof,
            &$early,
            &$closed,
            $cleanup,
            $sendEncrypted,
            $sendErrorAndEnd,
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
                        $sendErrorAndEnd('handshake required');

                        return;
                    }
                    try {
                        $session = $handshake->complete($frame->header);
                        $conn->write($this->codec->encode(new Frame(['op' => 'handshake_hello', ...$handshake->createHello()])));
                    } catch (Throwable $e) {
                        $sendErrorAndEnd($e->getMessage());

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
                if (!$opening) {
                    if ($op !== 'tunnel.open') {
                        $sendErrorAndEnd('expected tunnel.open');

                        return;
                    }
                    $targetPort = $inner->header['target_port'] ?? null;
                    if (!is_int($targetPort) || $targetPort < 1024 || $targetPort > 65535) {
                        $sendErrorAndEnd('invalid tunnel target_port');

                        return;
                    }
                    $peer = $this->trustStore->get($session->remotePeerId);
                    if ($peer === null) {
                        $sendErrorAndEnd('untrusted peer');

                        return;
                    }
                    $decision = $this->policy->authorize($peer, CapabilityScope::NetTunnelLoopback, [
                        'network_scope' => NetworkScope::Lan,
                        'target_port' => $targetPort,
                    ]);
                    if (!$decision->allowed) {
                        // Backward-compatible fallback for legacy peers using CapabilityScope::Control.
                        $decision = $this->policy->authorize($peer, CapabilityScope::Control, ['network_scope' => NetworkScope::Lan]);
                    }
                    if (!$decision->allowed) {
                        $sendErrorAndEnd($decision->reason);

                        return;
                    }
                    if (!in_array($targetPort, $this->allowedTargetPorts, true)) {
                        $sendErrorAndEnd('target port is not allowlisted');

                        return;
                    }

                    $opening = true;
                    $this->connector->connect('tcp://' . self::LOOPBACK . ':' . $targetPort)->then(
                        function (ConnectionInterface $local) use (
                            &$target,
                            &$ready,
                            &$peerEof,
                            &$early,
                            &$closed,
                            $conn,
                            $sendEncrypted,
                            $cleanup,
                        ): void {
                            if ($closed) {
                                $local->close();

                                return;
                            }
                            $target = $local;
                            $this->sockets[spl_object_id($local)] = $local;
                            $ready = true;

                            $local->on('data', static function (string $data) use (&$closed, $sendEncrypted): void {
                                if ($closed || $data === '') {
                                    return;
                                }
                                foreach (str_split($data, self::MAX_CHUNK_BYTES) as $piece) {
                                    $sendEncrypted(new Frame(['op' => 'tunnel.data'], $piece));
                                }
                            });
                            $local->on('close', static function () use (&$closed, $conn, $sendEncrypted): void {
                                if (!$closed) {
                                    $sendEncrypted(new Frame(['op' => 'tunnel.eof']));
                                    $conn->end();
                                }
                            });
                            $local->on('error', $cleanup);

                            $sendEncrypted(new Frame(['op' => 'tunnel.ready']));
                            if ($early !== '') {
                                $local->write($early);
                                $early = '';
                            }
                            if ($peerEof) {
                                $local->end();
                            }
                        },
                        static function (Throwable $e) use (&$closed, $sendErrorAndEnd): void {
                            if (!$closed) {
                                $sendErrorAndEnd('tunnel target unavailable: ' . $e->getMessage());
                            }
                        },
                    );
                    continue;
                }

                if ($op === 'tunnel.data') {
                    if ($ready && $target !== null) {
                        if ($inner->payload !== '') {
                            $target->write($inner->payload);
                        }
                    } else {
                        if (strlen($early) + strlen($inner->payload) > self::MAX_EARLY_BUFFER_BYTES) {
                            $sendErrorAndEnd('early tunnel buffer exceeded');

                            return;
                        }
                        $early .= $inner->payload;
                    }
                } elseif ($op === 'tunnel.eof') {
                    $peerEof = true;
                    if ($ready && $target !== null) {
                        $target->end();
                    }
                } else {
                    $sendErrorAndEnd('unsupported tunnel op: ' . $op);

                    return;
                }
            }
        });
    }
}
