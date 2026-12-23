<?php

declare(strict_types=1);

namespace Pteri;

/**
 * Nonce store in a database table, shared by every request and server.
 * Works with MySQL, MariaDB, PostgreSQL and SQLite. Call createTable() once.
 */
final class PdoNonceStore implements NonceStore
{
    public function __construct(private readonly \PDO $pdo, private readonly string $table = 'pteri_nonces')
    {
        if (preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/D', $table) !== 1) {
            throw new \InvalidArgumentException('table name may contain only letters, digits and _');
        }
    }

    public function createTable(): void
    {
        $this->run("CREATE TABLE IF NOT EXISTS {$this->table} (id CHAR(64) NOT NULL PRIMARY KEY, expires_at BIGINT NOT NULL)");
    }

    public function checkAndSet(string $key, int $expiresAt, int $now): bool
    {
        // Hashed, so a case-insensitive database collation cannot confuse two nonces.
        $id = hash('sha256', $key);
        $this->run("DELETE FROM {$this->table} WHERE id = ? AND expires_at <= ?", [$id, $now]);
        if (random_int(1, 100) === 1) {
            $this->run("DELETE FROM {$this->table} WHERE expires_at <= ?", [$now]);
        }
        try {
            // The primary key makes this atomic: of two simultaneous requests, only one can insert.
            $this->run("INSERT INTO {$this->table} (id, expires_at) VALUES (?, ?)", [$id, $expiresAt]);

            return true;
        } catch (\PDOException $e) {
            if ($this->isStored($id)) {
                return false;
            }
            throw $e;
        }
    }

    private function isStored(string $id): bool
    {
        return $this->run("SELECT 1 FROM {$this->table} WHERE id = ?", [$id])->fetchColumn() !== false;
    }

    /** @param list<int|string> $params */
    private function run(string $sql, array $params = []): \PDOStatement
    {
        $statement = $this->pdo->prepare($sql);
        // PDO can be configured to return false instead of throwing. Never let that look like success.
        if ($statement === false || $statement->execute($params) === false) {
            throw new \PDOException('nonce store query failed');
        }

        return $statement;
    }
}
