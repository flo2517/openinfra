package neutron

import (
	"context"
	"errors"
	"github.com/google/uuid"
	"github.com/openinfra/network/internal/openstackapi/createkey"
	"net"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// isUniqueViolation reports whether err is a Postgres unique-constraint
// violation (SQLSTATE 23505) -- the same lightweight error-code check
// internal/openstackapi/glance/internal/projects already use for their
// own unique-index-backed conflict errors (e.g.
// projects.ErrProjectNameTaken).
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// PostgresNetworkRepository implements NetworkRepository.
type PostgresNetworkRepository struct{ pool *pgxpool.Pool }

func NewPostgresNetworkRepository(pool *pgxpool.Pool) *PostgresNetworkRepository {
	return &PostgresNetworkRepository{pool: pool}
}

func (r *PostgresNetworkRepository) CreateNetwork(ctx context.Context, network Network) (Network, error) {
	if err := inTx(ctx, r.pool, func(q createkey.Querier) error { return insertNetwork(ctx, q, &network) }); err != nil {
		return Network{}, err
	}
	return network, nil
}

// CreateNetworkWithKey creates a network under an Idempotency-Key (ADR-087, see createkey).
func (r *PostgresNetworkRepository) CreateNetworkWithKey(ctx context.Context, network Network, key, requestHash string) (Network, bool, error) {
	id, replayed, err := createkey.Run(ctx, r.pool, "neutron.network", network.ProjectID, key, requestHash, uuid.NewString,
		func(ctx context.Context, q createkey.Querier, id string) error {
			network.NetworkID = id
			return insertNetwork(ctx, q, &network)
		})
	if err != nil {
		return Network{}, false, err
	}
	if replayed {
		stored, err := r.GetNetwork(ctx, id, network.ProjectID)
		return createkey.Stored(stored, err, ErrNetworkNotFound)
	}
	return network, false, nil
}

func insertNetwork(ctx context.Context, q createkey.Querier, network *Network) error {
	if err := reserveNetworkObject(ctx, q, network.ProjectID); err != nil {
		return err
	}
	return q.QueryRow(ctx, `
		INSERT INTO neutron_networks (network_id, project_id, name, shared)
		VALUES ($1, $2, $3, $4)
		RETURNING created_at`,
		network.NetworkID, network.ProjectID, network.Name, network.Shared,
	).Scan(&network.CreatedAt)
}

func (r *PostgresNetworkRepository) GetNetwork(ctx context.Context, networkID, projectID string) (Network, error) {
	var network Network
	err := r.pool.QueryRow(ctx, `
		SELECT network_id, project_id, name, shared, created_at
		FROM neutron_networks
		WHERE network_id = $1 AND deleted_at IS NULL AND (project_id = $2 OR shared = true)`,
		networkID, projectID,
	).Scan(&network.NetworkID, &network.ProjectID, &network.Name, &network.Shared, &network.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Network{}, ErrNetworkNotFound
	}
	if err != nil {
		return Network{}, err
	}
	return network, nil
}

func (r *PostgresNetworkRepository) ListNetworks(ctx context.Context, projectID string) ([]Network, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT network_id, project_id, name, shared, created_at
		FROM neutron_networks
		WHERE deleted_at IS NULL AND (project_id = $1 OR shared = true)
		ORDER BY created_at, network_id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var networks []Network
	for rows.Next() {
		var network Network
		if err := rows.Scan(&network.NetworkID, &network.ProjectID, &network.Name, &network.Shared, &network.CreatedAt); err != nil {
			return nil, err
		}
		networks = append(networks, network)
	}
	return networks, rows.Err()
}

func (r *PostgresNetworkRepository) DeleteNetwork(ctx context.Context, networkID, projectID string) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE neutron_networks SET deleted_at = now()
		WHERE network_id = $1 AND project_id = $2 AND deleted_at IS NULL
		  AND NOT EXISTS (SELECT 1 FROM neutron_subnets s WHERE s.network_id = neutron_networks.network_id AND s.deleted_at IS NULL)`,
		networkID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	// Diagnose why the atomic transition above matched zero rows: either
	// the network is not visible for a write by this project (unknown, or
	// merely shared-with rather than owned), or it exists and is owned
	// but still has live subnets.
	if _, err := r.GetNetwork(ctx, networkID, projectID); errors.Is(err, ErrNetworkNotFound) {
		return ErrNetworkNotFound
	} else if err != nil {
		return err
	}
	var ownedHere bool
	if err := r.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM neutron_networks WHERE network_id=$1 AND project_id=$2 AND deleted_at IS NULL)`, networkID, projectID).Scan(&ownedHere); err != nil {
		return err
	}
	if !ownedHere {
		return ErrNetworkNotFound
	}
	return ErrNetworkHasSubnets
}

// CreateSubnet inserts a new subnet after checking the requested CIDR
// against ADR-010's legacy overlay range and every other live subnet's
// CIDR for an overlap (not just an exact-string match -- the unique index
// migration 000022 defines only catches identical CIDR values; two
// differently-sized, overlapping CIDRs like 10.0.0.0/24 and 10.0.0.0/25
// would not collide on that index alone). This overlap scan and the
// subsequent INSERT are two separate statements, not one transaction with
// a table-level lock -- a small, deliberately-accepted race window
// between two concurrent CreateSubnet calls choosing overlapping-but-
// distinct CIDRs at the same instant. This is a documented, non-security
// gap (IPAM correctness, not tenant isolation: the worst outcome is two
// subnets whose address ranges overlap, an operational misconfiguration a
// human can detect and fix, never a way for one tenant's traffic to reach
// another's) -- flagged explicitly rather than silently accepted, per the
// task's own instruction to flag every judgment call.
func (r *PostgresNetworkRepository) CreateSubnet(ctx context.Context, subnet Subnet) (Subnet, error) {
	if err := inTx(ctx, r.pool, func(q createkey.Querier) error { return createSubnetIn(ctx, q, &subnet) }); err != nil {
		return Subnet{}, err
	}
	return subnet, nil
}

// CreateSubnetWithKey creates a subnet under an Idempotency-Key (ADR-087, see createkey).
func (r *PostgresNetworkRepository) CreateSubnetWithKey(ctx context.Context, subnet Subnet, key, requestHash string) (Subnet, bool, error) {
	id, replayed, err := createkey.Run(ctx, r.pool, "neutron.subnet", subnet.ProjectID, key, requestHash, uuid.NewString,
		func(ctx context.Context, q createkey.Querier, id string) error {
			subnet.SubnetID = id
			return createSubnetIn(ctx, q, &subnet)
		})
	if err != nil {
		return Subnet{}, false, err
	}
	if replayed {
		stored, err := r.GetSubnet(ctx, id, subnet.ProjectID)
		return createkey.Stored(stored, err, ErrSubnetNotFound)
	}
	return subnet, false, nil
}

// createSubnetIn checks the CIDR against the live subnets and inserts the subnet, in the querier it is given.
func createSubnetIn(ctx context.Context, q createkey.Querier, subnet *Subnet) error {
	if _, _, err := net.ParseCIDR(subnet.CIDR); err != nil {
		return ErrInvalidCIDR
	}
	if err := reserveNetworkObject(ctx, q, subnet.ProjectID); err != nil {
		return err
	}
	rows, err := q.Query(ctx, `SELECT cidr FROM neutron_subnets WHERE deleted_at IS NULL`)
	if err != nil {
		return err
	}
	var existingCIDRs []string
	for rows.Next() {
		var cidr string
		if err := rows.Scan(&cidr); err != nil {
			rows.Close()
			return err
		}
		existingCIDRs = append(existingCIDRs, cidr)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, existing := range existingCIDRs {
		if cidrsOverlap(subnet.CIDR, existing) {
			return ErrSubnetCIDRInUse
		}
	}
	err = q.QueryRow(ctx, `
		INSERT INTO neutron_subnets (subnet_id, network_id, project_id, cidr, gateway_ip)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING created_at`,
		subnet.SubnetID, subnet.NetworkID, subnet.ProjectID, subnet.CIDR, subnet.GatewayIP,
	).Scan(&subnet.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrSubnetCIDRInUse
		}
		return err
	}
	return nil
}

// cidrsOverlap reports whether a and b (both already-validated CIDR
// strings) describe any address in common.
func cidrsOverlap(a, b string) bool {
	_, netA, errA := net.ParseCIDR(a)
	_, netB, errB := net.ParseCIDR(b)
	if errA != nil || errB != nil {
		return false
	}
	return netA.Contains(netB.IP) || netB.Contains(netA.IP)
}

func (r *PostgresNetworkRepository) GetSubnet(ctx context.Context, subnetID, projectID string) (Subnet, error) {
	var subnet Subnet
	err := r.pool.QueryRow(ctx, `
		SELECT subnet_id, network_id, project_id, cidr, gateway_ip, created_at
		FROM neutron_subnets
		WHERE subnet_id = $1 AND project_id = $2 AND deleted_at IS NULL`,
		subnetID, projectID,
	).Scan(&subnet.SubnetID, &subnet.NetworkID, &subnet.ProjectID, &subnet.CIDR, &subnet.GatewayIP, &subnet.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Subnet{}, ErrSubnetNotFound
	}
	if err != nil {
		return Subnet{}, err
	}
	return subnet, nil
}

func (r *PostgresNetworkRepository) ListSubnets(ctx context.Context, networkID, projectID string) ([]Subnet, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT subnet_id, network_id, project_id, cidr, gateway_ip, created_at
		FROM neutron_subnets
		WHERE project_id = $1 AND deleted_at IS NULL AND ($2 = '' OR network_id = $2::uuid)
		ORDER BY created_at, subnet_id`, projectID, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var subnets []Subnet
	for rows.Next() {
		var subnet Subnet
		if err := rows.Scan(&subnet.SubnetID, &subnet.NetworkID, &subnet.ProjectID, &subnet.CIDR, &subnet.GatewayIP, &subnet.CreatedAt); err != nil {
			return nil, err
		}
		subnets = append(subnets, subnet)
	}
	return subnets, rows.Err()
}

// DeleteSubnet takes the same advisory lock on the subnet that createPortIn takes, so a port being created in this
// subnet commits first (and this delete sees it), or waits for this delete and then finds the subnet gone.
func (r *PostgresNetworkRepository) DeleteSubnet(ctx context.Context, subnetID, projectID string) error {
	// The lock is taken on the text of the id, and an id has several spellings: both sides use the one the database gives.
	parsed, err := uuid.Parse(subnetID)
	if err != nil {
		return ErrSubnetNotFound
	}
	subnetID = parsed.String()
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, subnetID); err != nil {
		return err
	}
	// A second statement: it takes its snapshot after the lock is granted, so it sees the ports committed while waiting.
	tag, err := tx.Exec(ctx, `
		UPDATE neutron_subnets SET deleted_at = now()
		WHERE subnet_id = $1 AND project_id = $2 AND deleted_at IS NULL
		  AND NOT EXISTS (SELECT 1 FROM neutron_ports p WHERE p.subnet_id = neutron_subnets.subnet_id AND p.deleted_at IS NULL)`,
		subnetID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return tx.Commit(ctx)
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM neutron_subnets WHERE subnet_id = $1 AND project_id = $2 AND deleted_at IS NULL)`, subnetID, projectID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrSubnetNotFound
	}
	return ErrSubnetHasPorts
}

// PostgresPortRepository implements PortRepository.
type PostgresPortRepository struct{ pool *pgxpool.Pool }

func NewPostgresPortRepository(pool *pgxpool.Pool) *PostgresPortRepository {
	return &PostgresPortRepository{pool: pool}
}

// CreatePort allocates fixed_ip inside a transaction serialized by a
// Postgres advisory lock keyed on subnet_id -- concurrent CreatePort
// calls against the *same* subnet queue up and each sees the other's
// just-inserted rows (pg_advisory_xact_lock blocks, and the lock is held
// for the whole transaction, released automatically at commit/rollback);
// concurrent calls against *different* subnets proceed independently.
// This is the transactional analogue of internal/wireguard.Manager's own
// in-process mutex around port reservation (wireguard.go's
// reservePortLocked, held across the whole Allocate call) -- the same
// "serialize the scan-then-claim so two callers can never both pick the
// same next-available slot" shape, just enforced at the database instead
// of in one process's memory, since CreatePort must be safe across
// multiple Control Plane replicas sharing one Postgres instance, not just
// multiple goroutines in one process.
func (r *PostgresPortRepository) CreatePort(ctx context.Context, port Port, groupIDs []string) (Port, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Port{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := createPortIn(ctx, tx, &port); err != nil {
		return Port{}, err
	}
	if err := attachGroupsIn(ctx, tx, port.PortID, port.ProjectID, groupIDs); err != nil {
		return Port{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Port{}, err
	}
	return port, nil
}

// CreatePortWithKey creates a port under an Idempotency-Key (ADR-087, see createkey).
func (r *PostgresPortRepository) CreatePortWithKey(ctx context.Context, port Port, groupIDs []string, key, requestHash string) (Port, bool, error) {
	id, replayed, err := createkey.Run(ctx, r.pool, "neutron.port", port.ProjectID, key, requestHash, uuid.NewString,
		func(ctx context.Context, q createkey.Querier, id string) error {
			port.PortID = id
			if err := createPortIn(ctx, q, &port); err != nil {
				return err
			}
			return attachGroupsIn(ctx, q, id, port.ProjectID, groupIDs)
		})
	if err != nil {
		return Port{}, false, err
	}
	if replayed {
		stored, err := r.GetPort(ctx, id, port.ProjectID)
		return createkey.Stored(stored, err, ErrPortNotFound)
	}
	return port, false, nil
}

// attachGroupsIn attaches the named security groups to a port in the querier it is given. Every group must be a live
// group of the port's project; the caller's transaction makes a refusal leave the port uncreated. Attaching a group
// twice is a no-op.
func attachGroupsIn(ctx context.Context, q createkey.Querier, portID, projectID string, groupIDs []string) error {
	for _, groupID := range groupIDs {
		// The group's row is held to the end of the transaction, so a delete of the group waits and then sees this port.
		var one int
		err := q.QueryRow(ctx, `SELECT 1 FROM neutron_security_groups WHERE security_group_id=$1 AND project_id=$2 AND deleted_at IS NULL FOR SHARE`, groupID, projectID).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSecurityGroupNotFound
		}
		if err != nil {
			return err
		}
	}
	for _, groupID := range groupIDs {
		if _, err := q.Exec(ctx, `INSERT INTO neutron_port_security_groups (port_id, security_group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, portID, groupID); err != nil {
			return err
		}
	}
	return nil
}

// createPortIn allocates a fixed IP under the subnet's advisory lock and inserts the port, in the querier it is given.
func createPortIn(ctx context.Context, q createkey.Querier, port *Port) error {
	if err := reserveNetworkObject(ctx, q, port.ProjectID); err != nil {
		return err
	}
	var err error
	var lockKey int64
	if err := q.QueryRow(ctx, `SELECT hashtextextended($1, 0)`, port.SubnetID).Scan(&lockKey); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return err
	}

	var cidr string
	var gatewayIP *string
	err = q.QueryRow(ctx, `SELECT cidr, gateway_ip FROM neutron_subnets WHERE subnet_id = $1 AND deleted_at IS NULL`, port.SubnetID).Scan(&cidr, &gatewayIP)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSubnetNotFound
	}
	if err != nil {
		return err
	}

	rows, err := q.Query(ctx, `SELECT fixed_ip FROM neutron_ports WHERE subnet_id = $1 AND deleted_at IS NULL`, port.SubnetID)
	if err != nil {
		return err
	}
	taken := make(map[string]struct{})
	for rows.Next() {
		var fixedIP string
		if err := rows.Scan(&fixedIP); err != nil {
			rows.Close()
			return err
		}
		taken[fixedIP] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return err
	}

	fixedIP, err := allocateFromPool(cidr, gatewayIP, taken)
	if err != nil {
		return err
	}
	port.FixedIP = fixedIP

	err = q.QueryRow(ctx, `
		INSERT INTO neutron_ports (port_id, network_id, subnet_id, project_id, fixed_ip)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING created_at`,
		port.PortID, port.NetworkID, port.SubnetID, port.ProjectID, fixedIP,
	).Scan(&port.CreatedAt)
	if err != nil {
		return err
	}
	return nil
}

func (r *PostgresPortRepository) GetPort(ctx context.Context, portID, projectID string) (Port, error) {
	var port Port
	err := r.pool.QueryRow(ctx, `
		SELECT port_id, network_id, subnet_id, project_id, fixed_ip, workload_id, created_at
		FROM neutron_ports
		WHERE port_id = $1 AND project_id = $2 AND deleted_at IS NULL`,
		portID, projectID,
	).Scan(&port.PortID, &port.NetworkID, &port.SubnetID, &port.ProjectID, &port.FixedIP, &port.WorkloadID, &port.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Port{}, ErrPortNotFound
	}
	if err != nil {
		return Port{}, err
	}
	return port, nil
}

func (r *PostgresPortRepository) ListPorts(ctx context.Context, networkID, projectID string) ([]Port, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT port_id, network_id, subnet_id, project_id, fixed_ip, workload_id, created_at
		FROM neutron_ports
		WHERE project_id = $1 AND deleted_at IS NULL AND ($2 = '' OR network_id = $2::uuid)
		ORDER BY created_at, port_id`, projectID, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ports []Port
	for rows.Next() {
		var port Port
		if err := rows.Scan(&port.PortID, &port.NetworkID, &port.SubnetID, &port.ProjectID, &port.FixedIP, &port.WorkloadID, &port.CreatedAt); err != nil {
			return nil, err
		}
		ports = append(ports, port)
	}
	return ports, rows.Err()
}

func (r *PostgresPortRepository) DeletePort(ctx context.Context, portID, projectID string) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE neutron_ports SET deleted_at = now()
		WHERE port_id = $1 AND project_id = $2 AND deleted_at IS NULL AND workload_id IS NULL`,
		portID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	existing, err := r.GetPort(ctx, portID, projectID)
	if errors.Is(err, ErrPortNotFound) {
		return ErrPortNotFound
	}
	if err != nil {
		return err
	}
	if existing.WorkloadID != nil {
		return ErrPortBound
	}
	return ErrPortNotFound
}

// BindPort binds the port to a workload whose port was not read yet (see rules_in_force.go). Binding a port again to the
// workload it already has changes nothing.
func (r *PostgresPortRepository) BindPort(ctx context.Context, portID, projectID, workloadID string) (Port, error) {
	parsed, err := uuid.Parse(workloadID)
	if err != nil {
		return Port{}, ErrWorkloadNotOwned
	}
	workloadID = parsed.String()
	err = inTx(ctx, r.pool, func(q createkey.Querier) error {
		bound, err := lockPort(ctx, q, portID, projectID)
		if err != nil {
			return err
		}
		if bound != nil {
			if *bound == workloadID {
				return nil
			}
			return ErrPortAlreadyBound
		}
		// The port's groups are held: a rule changes before this bind, or after it and then sees the workload.
		if _, err := q.Exec(ctx, `
			SELECT 1 FROM neutron_security_groups g
			WHERE g.security_group_id IN (SELECT security_group_id FROM neutron_port_security_groups WHERE port_id = $1)
			ORDER BY g.security_group_id FOR SHARE`, portID); err != nil {
			return err
		}
		if err := lockWorkloadBeforeDeploy(ctx, q, workloadID); err != nil {
			return err
		}
		_, err = q.Exec(ctx, `UPDATE neutron_ports SET workload_id = $2 WHERE port_id = $1`, portID, workloadID)
		if err != nil && isUniqueViolation(err) {
			return ErrWorkloadAlreadyHasPort
		}
		return err
	})
	if err != nil {
		return Port{}, err
	}
	return r.GetPort(ctx, portID, projectID)
}

func (r *PostgresPortRepository) UnbindPort(ctx context.Context, portID, projectID string) (Port, error) {
	err := inTx(ctx, r.pool, func(q createkey.Querier) error {
		if _, err := lockPort(ctx, q, portID, projectID); err != nil {
			return err
		}
		if err := refusePortInForce(ctx, q, portID); err != nil {
			return err
		}
		_, err := q.Exec(ctx, `UPDATE neutron_ports SET workload_id = NULL WHERE port_id = $1`, portID)
		return err
	})
	if err != nil {
		return Port{}, err
	}
	return r.GetPort(ctx, portID, projectID)
}

func (r *PostgresPortRepository) PortForWorkload(ctx context.Context, workloadID string) (Port, bool, error) {
	var port Port
	err := r.pool.QueryRow(ctx, `
		SELECT port_id, network_id, subnet_id, project_id, fixed_ip, workload_id, created_at
		FROM neutron_ports
		WHERE workload_id = $1 AND deleted_at IS NULL`, workloadID,
	).Scan(&port.PortID, &port.NetworkID, &port.SubnetID, &port.ProjectID, &port.FixedIP, &port.WorkloadID, &port.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Port{}, false, nil
	}
	if err != nil {
		return Port{}, false, err
	}
	return port, true, nil
}

// PostgresSecurityGroupRepository implements SecurityGroupRepository.
type PostgresSecurityGroupRepository struct{ pool *pgxpool.Pool }

func NewPostgresSecurityGroupRepository(pool *pgxpool.Pool) *PostgresSecurityGroupRepository {
	return &PostgresSecurityGroupRepository{pool: pool}
}

func (r *PostgresSecurityGroupRepository) CreateSecurityGroup(ctx context.Context, group SecurityGroup) (SecurityGroup, error) {
	if err := inTx(ctx, r.pool, func(q createkey.Querier) error { return insertSecurityGroup(ctx, q, &group) }); err != nil {
		return SecurityGroup{}, err
	}
	return group, nil
}

// CreateSecurityGroupWithKey creates a security group under an Idempotency-Key (ADR-087, see createkey).
func (r *PostgresSecurityGroupRepository) CreateSecurityGroupWithKey(ctx context.Context, group SecurityGroup, key, requestHash string) (SecurityGroup, bool, error) {
	id, replayed, err := createkey.Run(ctx, r.pool, "neutron.security_group", group.ProjectID, key, requestHash, uuid.NewString,
		func(ctx context.Context, q createkey.Querier, id string) error {
			group.SecurityGroupID = id
			return insertSecurityGroup(ctx, q, &group)
		})
	if err != nil {
		return SecurityGroup{}, false, err
	}
	if replayed {
		stored, err := r.GetSecurityGroup(ctx, id, group.ProjectID)
		return createkey.Stored(stored, err, ErrSecurityGroupNotFound)
	}
	return group, false, nil
}

func insertSecurityGroup(ctx context.Context, q createkey.Querier, group *SecurityGroup) error {
	if err := reserveNetworkObject(ctx, q, group.ProjectID); err != nil {
		return err
	}
	return q.QueryRow(ctx, `
		INSERT INTO neutron_security_groups (security_group_id, project_id, name, description)
		VALUES ($1, $2, $3, $4)
		RETURNING created_at`,
		group.SecurityGroupID, group.ProjectID, group.Name, group.Description,
	).Scan(&group.CreatedAt)
}

func (r *PostgresSecurityGroupRepository) GetSecurityGroup(ctx context.Context, groupID, projectID string) (SecurityGroup, error) {
	var group SecurityGroup
	err := r.pool.QueryRow(ctx, `
		SELECT security_group_id, project_id, name, description, created_at
		FROM neutron_security_groups
		WHERE security_group_id = $1 AND project_id = $2 AND deleted_at IS NULL`,
		groupID, projectID,
	).Scan(&group.SecurityGroupID, &group.ProjectID, &group.Name, &group.Description, &group.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SecurityGroup{}, ErrSecurityGroupNotFound
	}
	if err != nil {
		return SecurityGroup{}, err
	}
	return group, nil
}

func (r *PostgresSecurityGroupRepository) ListSecurityGroups(ctx context.Context, projectID string) ([]SecurityGroup, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT security_group_id, project_id, name, description, created_at
		FROM neutron_security_groups
		WHERE project_id = $1 AND deleted_at IS NULL
		ORDER BY created_at, security_group_id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []SecurityGroup
	for rows.Next() {
		var group SecurityGroup
		if err := rows.Scan(&group.SecurityGroupID, &group.ProjectID, &group.Name, &group.Description, &group.CreatedAt); err != nil {
			return nil, err
		}
		groups = append(groups, group)
	}
	return groups, rows.Err()
}

// DeleteSecurityGroup locks the group row first. ReplacePortGroups takes that row FOR SHARE, so an attach that holds it
// commits before this delete reads, and an attach that comes second waits and then finds the group deleted. The
// NOT EXISTS is a second statement: it sees the attachments committed while the lock was waited for.
func (r *PostgresSecurityGroupRepository) DeleteSecurityGroup(ctx context.Context, groupID, projectID string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var lockedID string
	err = tx.QueryRow(ctx, `SELECT security_group_id FROM neutron_security_groups WHERE security_group_id = $1 AND project_id = $2 AND deleted_at IS NULL FOR UPDATE`, groupID, projectID).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSecurityGroupNotFound
	}
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE neutron_security_groups SET deleted_at = now()
		WHERE security_group_id = $1 AND project_id = $2 AND deleted_at IS NULL
		  AND NOT EXISTS (
		    SELECT 1 FROM neutron_port_security_groups psg
		    JOIN neutron_ports p ON p.port_id = psg.port_id AND p.deleted_at IS NULL
		    WHERE psg.security_group_id = neutron_security_groups.security_group_id
		  )`,
		groupID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrSecurityGroupInUse
	}
	return tx.Commit(ctx)
}

func (r *PostgresSecurityGroupRepository) CreateRule(ctx context.Context, rule SecurityGroupRule) (SecurityGroupRule, error) {
	if err := inTx(ctx, r.pool, func(q createkey.Querier) error { return insertRule(ctx, q, rule) }); err != nil {
		return SecurityGroupRule{}, err
	}
	return rule, nil
}

// CreateRuleWithKey creates a security group rule under an Idempotency-Key (ADR-087, see createkey).
func (r *PostgresSecurityGroupRepository) CreateRuleWithKey(ctx context.Context, rule SecurityGroupRule, key, requestHash string) (SecurityGroupRule, bool, error) {
	id, replayed, err := createkey.Run(ctx, r.pool, "neutron.security_group_rule", rule.ProjectID, key, requestHash, uuid.NewString,
		func(ctx context.Context, q createkey.Querier, id string) error {
			rule.RuleID = id
			return insertRule(ctx, q, rule)
		})
	if err != nil {
		return SecurityGroupRule{}, false, err
	}
	if replayed {
		stored, err := r.GetRule(ctx, id, rule.ProjectID)
		return createkey.Stored(stored, err, ErrRuleNotFound)
	}
	return rule, false, nil
}

func insertRule(ctx context.Context, q createkey.Querier, rule SecurityGroupRule) error {
	if err := reserveNetworkObject(ctx, q, rule.ProjectID); err != nil {
		return err
	}
	if err := lockGroupForRuleChange(ctx, q, rule.SecurityGroupID, rule.ProjectID); err != nil {
		return err
	}
	_, err := q.Exec(ctx, `
		INSERT INTO neutron_security_group_rules (rule_id, security_group_id, project_id, direction, protocol, port_range_min, port_range_max, remote_ip_prefix)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		rule.RuleID, rule.SecurityGroupID, rule.ProjectID, rule.Direction, rule.Protocol, rule.PortRangeMin, rule.PortRangeMax, rule.RemoteIPPrefix)
	if err != nil && isUniqueViolation(err) {
		return ErrDuplicateRule
	}
	return err
}

func (r *PostgresSecurityGroupRepository) GetRule(ctx context.Context, ruleID, projectID string) (SecurityGroupRule, error) {
	var rule SecurityGroupRule
	err := r.pool.QueryRow(ctx, `
		SELECT rule_id, security_group_id, project_id, direction, protocol, port_range_min, port_range_max, remote_ip_prefix
		FROM neutron_security_group_rules
		WHERE rule_id = $1 AND project_id = $2`,
		ruleID, projectID,
	).Scan(&rule.RuleID, &rule.SecurityGroupID, &rule.ProjectID, &rule.Direction, &rule.Protocol, &rule.PortRangeMin, &rule.PortRangeMax, &rule.RemoteIPPrefix)
	if errors.Is(err, pgx.ErrNoRows) {
		return SecurityGroupRule{}, ErrRuleNotFound
	}
	if err != nil {
		return SecurityGroupRule{}, err
	}
	return rule, nil
}

func (r *PostgresSecurityGroupRepository) ListRules(ctx context.Context, groupID, projectID string) ([]SecurityGroupRule, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT rule_id, security_group_id, project_id, direction, protocol, port_range_min, port_range_max, remote_ip_prefix
		FROM neutron_security_group_rules
		WHERE security_group_id = $1 AND project_id = $2
		ORDER BY created_at, rule_id`, groupID, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []SecurityGroupRule
	for rows.Next() {
		var rule SecurityGroupRule
		if err := rows.Scan(&rule.RuleID, &rule.SecurityGroupID, &rule.ProjectID, &rule.Direction, &rule.Protocol, &rule.PortRangeMin, &rule.PortRangeMax, &rule.RemoteIPPrefix); err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, rows.Err()
}

func (r *PostgresSecurityGroupRepository) DeleteRule(ctx context.Context, ruleID, projectID string) error {
	return inTx(ctx, r.pool, func(q createkey.Querier) error {
		var groupID string
		err := q.QueryRow(ctx, `SELECT security_group_id FROM neutron_security_group_rules WHERE rule_id = $1 AND project_id = $2`, ruleID, projectID).Scan(&groupID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRuleNotFound
		}
		if err != nil {
			return err
		}
		// The rules of a deleted group are in no use: they may go.
		if err := lockGroupForRuleChange(ctx, q, groupID, projectID); err != nil && !errors.Is(err, ErrSecurityGroupNotFound) {
			return err
		}
		tag, err := q.Exec(ctx, `DELETE FROM neutron_security_group_rules WHERE rule_id = $1 AND project_id = $2`, ruleID, projectID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrRuleNotFound
		}
		return nil
	})
}

// ReplacePortGroups atomically replaces portID's full attached-group set.
// Both the port and every requested group are re-validated as
// project-owned inside the same transaction as the replace itself (never
// a separate, unlocked check-then-write) -- ADR-035 §4/§5's tenant-
// isolation requirement, enforced structurally rather than trusted to a
// caller having already checked.
func (r *PostgresSecurityGroupRepository) ReplacePortGroups(ctx context.Context, portID, projectID string, groupIDs []string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The port row is locked first: two replaces of one port run one after the other, so the port ends with one of the
	// two sets and never with both.
	var lockedID string
	err = tx.QueryRow(ctx, `SELECT port_id FROM neutron_ports WHERE port_id=$1 AND project_id=$2 AND deleted_at IS NULL FOR UPDATE`, portID, projectID).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrPortNotFound
	}
	if err != nil {
		return err
	}
	// Every requested group is locked FOR SHARE, in id order (the order DeleteSecurityGroup's lock would also use), so
	// a concurrent delete of one of them waits for this replace and a delete that already committed is seen here.
	ids, err := uniqueSortedIDs(groupIDs)
	if err != nil {
		return ErrSecurityGroupNotFound
	}
	if len(ids) > 0 {
		rows, err := tx.Query(ctx, `SELECT security_group_id FROM neutron_security_groups WHERE project_id = $1 AND deleted_at IS NULL AND security_group_id = ANY($2) ORDER BY security_group_id FOR SHARE`, projectID, ids)
		if err != nil {
			return err
		}
		found := 0
		for rows.Next() {
			found++
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if found != len(ids) {
			return ErrSecurityGroupNotFound
		}
	}
	// A set that is already the port's own changes nothing; another one is refused while the port's workload runs.
	var current []string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(array_agg(security_group_id::text), '{}') FROM neutron_port_security_groups WHERE port_id = $1`, portID).Scan(&current); err != nil {
		return err
	}
	if current, err = uniqueSortedIDs(current); err != nil {
		return err
	}
	if slices.Equal(current, ids) {
		return tx.Commit(ctx)
	}
	if err := refusePortInForce(ctx, tx, portID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM neutron_port_security_groups WHERE port_id = $1`, portID); err != nil {
		return err
	}
	for _, groupID := range ids {
		if _, err := tx.Exec(ctx, `INSERT INTO neutron_port_security_groups (port_id, security_group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, portID, groupID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// ListForPort returns the unioned rule set across every security group
// currently attached to portID (ADR-035 §3 point 2: multiple groups are
// unioned, never intersected -- a plain, un-DISTINCT-ed JOIN naturally
// produces a union of rows here, with no separate aggregation logic
// needed). Deliberately returns an empty, non-nil slice when portID has
// no attachments or its attached group(s) hold no rules -- see this
// file's package doc comment for why that emptiness, never a sentinel, is
// the fail-closed signal.
func (r *PostgresSecurityGroupRepository) ListForPort(ctx context.Context, portID string) ([]SecurityGroupRule, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT r.rule_id, r.security_group_id, r.project_id, r.direction, r.protocol, r.port_range_min, r.port_range_max, r.remote_ip_prefix
		FROM neutron_security_group_rules r
		JOIN neutron_port_security_groups psg ON psg.security_group_id = r.security_group_id
		WHERE psg.port_id = $1
		ORDER BY r.created_at, r.rule_id`, portID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rules := make([]SecurityGroupRule, 0)
	for rows.Next() {
		var rule SecurityGroupRule
		if err := rows.Scan(&rule.RuleID, &rule.SecurityGroupID, &rule.ProjectID, &rule.Direction, &rule.Protocol, &rule.PortRangeMin, &rule.PortRangeMax, &rule.RemoteIPPrefix); err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, rows.Err()
}

// ListGroupIDsForPort reads neutron_port_security_groups directly --
// see the interface method's own doc comment for why this must not be
// derived from ListForPort's rule-shaped output.
func (r *PostgresSecurityGroupRepository) ListGroupIDsForPort(ctx context.Context, portID string) ([]string, error) {
	rows, err := r.pool.Query(ctx, `SELECT security_group_id FROM neutron_port_security_groups WHERE port_id = $1 ORDER BY created_at, security_group_id`, portID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groupIDs := make([]string, 0)
	for rows.Next() {
		var groupID string
		if err := rows.Scan(&groupID); err != nil {
			return nil, err
		}
		groupIDs = append(groupIDs, groupID)
	}
	return groupIDs, rows.Err()
}

// uniqueSortedIDs returns ids in their one canonical spelling, without duplicates, in ascending order.
func uniqueSortedIDs(ids []string) ([]string, error) {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		parsed, err := uuid.Parse(id)
		if err != nil {
			return nil, err
		}
		out = append(out, parsed.String())
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}
