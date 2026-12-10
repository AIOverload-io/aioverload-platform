//! The Project storage suite (ADR-0029 §13, M2): store-level coverage of
//! the project, membership and repository-reference queries, the item
//! filing reads and the Project/WorkItem attribute resolver — real
//! Postgres in a container, no bus, no iam: exactly what the storage
//! layer touches. No project face exists until M3, so the house's
//! face-driven acceptance cannot reach these paths yet — this focused
//! file holds them at the store level, and the M3 dual-face suite takes
//! the coverage over through the operations once the routes land.

mod support;

use aioverload_workitems::commands::WorkitemsOwners;
use aioverload_workitems::store::{JOURNAL_LEASE, ProjectIdTaken, Store};
use support::*;
use uuid::Uuid;

/// Boots one fresh, migrated Postgres and the store over it —
/// `Store::connect_and_migrate` applies the whole migration chain on a
/// fresh database, the store-level proof the chain still boots cleanly
/// (the acceptance suite's service subprocess proves it on the full
/// stack).
async fn boot_store() -> TestResult<(bollard::Docker, Container, Store)> {
    let docker = docker().await?;
    let suffix = Uuid::now_v7().simple().to_string();
    let suffix = &suffix[suffix.len() - 12..];
    let postgres = start_container(
        &docker,
        &format!("workitems-projects-pg-{suffix}"),
        "postgres:16-alpine",
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".to_string()],
        vec![],
    )
    .await?;
    let admin_url = format!(
        "postgres://postgres:postgres@127.0.0.1:{}/postgres",
        postgres.port
    );
    let admin_pool = {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match sqlx::PgPool::connect(&admin_url).await {
                Ok(pool) => {
                    if sqlx::query("SELECT 1").execute(&pool).await.is_ok() {
                        break pool;
                    }
                }
                Err(_) if attempt < 60 => {}
                Err(e) => return Err(format!("connecting to the test Postgres failed: {e}").into()),
            }
            if attempt >= 60 {
                return Err("the test Postgres never became ready".into());
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    };
    sqlx::query("CREATE DATABASE workitems")
        .execute(&admin_pool)
        .await?;
    admin_pool.close().await;
    let db_url = format!(
        "postgres://postgres:postgres@127.0.0.1:{}/workitems",
        postgres.port
    );
    let store = Store::connect_and_migrate(&db_url, JOURNAL_LEASE).await?;
    Ok((docker, postgres, store))
}

/// Inserts one raw item row — the test controls the filing directly (no
/// face carries a project until M4); the `force_implementing` precedent
/// of raw test SQL.
async fn insert_item(
    store: &Store,
    project_id: Option<Uuid>,
    type_name: &str,
    parent_id: Option<Uuid>,
    title: &str,
    reporter: Uuid,
) -> TestResult<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO work_items (id, type_name, parent_id, title, reporter_id, status, project_id) \
         VALUES ($1, $2, $3, $4, $5, 'backlog', $6)",
    )
    .bind(id)
    .bind(type_name)
    .bind(parent_id)
    .bind(title)
    .bind(reporter)
    .bind(project_id)
    .execute(store.pool())
    .await?;
    Ok(id)
}

/// M2-1 — project CRUD: create reads back with the `active` default, the
/// list is oldest-first, edit moves `updated_at`, the unknown id reads
/// `None` — and the status machine is atomic first-writer-wins: only the
/// expected status transitions, the lost race returns `false`, archive
/// is reversible. Since M3 the edit is first-writer-wins too (the M2
/// review's entry gate 1): only the writer holding the row's current
/// `updated_at` wins, the owner transfer rides the same atomic write, and
/// the list face's scoped read (entry gate 2) keeps own ∨ member apart
/// from the org-admin's unfiltered view.
#[tokio::test(flavor = "multi_thread")]
async fn project_crud_and_the_status_machine_are_first_writer_wins() -> TestResult {
    let (docker, postgres, store) = boot_store().await?;
    let owner = Uuid::now_v7();
    let first = Uuid::now_v7();
    let created = store
        .create_project(first, "Platform", "the platform work", owner)
        .await?;
    assert_eq!(created.id, first);
    assert_eq!(created.name, "Platform");
    assert_eq!(created.description, "the platform work");
    assert_eq!(created.owner_id, owner);
    assert_eq!(created.status, "active", "the status starts active");
    assert_eq!(created.created_at, created.updated_at);

    // a second project lists after the first, oldest first
    let second = Uuid::now_v7();
    store.create_project(second, "Factory", "", owner).await?;
    let listed = store.all_projects().await?;
    assert_eq!(
        listed.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![first, second],
        "the list is oldest first"
    );

    // the edit moves the mutable metadata and updated_at — but only for
    // the writer holding the row's current version (first-writer-wins)
    let version = store
        .project(first)
        .await?
        .expect("the project stands")
        .updated_at;
    assert!(
        store
            .update_project(
                first,
                "Platform v2",
                "the amended description",
                version,
                None
            )
            .await?
    );
    let edited = store.project(first).await?.expect("the project stands");
    assert_eq!(edited.name, "Platform v2");
    assert_eq!(edited.description, "the amended description");
    assert!(
        edited.updated_at > edited.created_at,
        "the edit advances updated_at"
    );
    assert!(
        !store
            .update_project(first, "Platform v3", "", version, None)
            .await?,
        "a writer holding the stale version loses the first-writer-wins race"
    );
    assert_eq!(
        store
            .project(first)
            .await?
            .expect("the project stands")
            .name,
        "Platform v2",
        "the lost edit wrote nothing"
    );

    // the list face's SQL-scoped rows (entry gate 2): a foreign caller
    // sees nothing, the owner sees both rows, a member sees the one they
    // belong to, the org-admin sees every row — asserted while the owner
    // still owns both (the transfer below moves the first)
    let foreign = Uuid::now_v7();
    let member = Uuid::now_v7();
    store.add_project_member(second, member, owner).await?;
    assert!(store.projects_visible_to(foreign, false).await?.is_empty());
    let visible = store.projects_visible_to(owner, false).await?;
    assert_eq!(
        visible.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![first, second],
        "the owner sees the rows they own"
    );
    let visible = store.projects_visible_to(member, false).await?;
    assert_eq!(
        visible.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![second],
        "a member sees the rows they belong to"
    );
    let visible = store.projects_visible_to(foreign, true).await?;
    assert_eq!(
        visible.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![first, second],
        "the org-admin sees every row"
    );

    // the owner transfer rides the same atomic write: NULL leaves the
    // owner untouched, a transfer moves it under the same version rule
    let version = store
        .project(first)
        .await?
        .expect("the project stands")
        .updated_at;
    let successor = Uuid::now_v7();
    assert!(
        store
            .update_project(
                first,
                "Platform v2",
                "the amended description",
                version,
                Some(successor)
            )
            .await?
    );
    assert_eq!(
        store
            .project(first)
            .await?
            .expect("the project stands")
            .owner_id,
        successor,
        "the owner transfer landed"
    );
    assert!(
        !store
            .update_project(
                first,
                "Platform v2",
                "the amended description",
                version,
                Some(successor)
            )
            .await?,
        "the stale-version transfer loses the same race"
    );

    // the status machine: archive wins once, the replayed archive loses,
    // restore wins again
    assert!(
        store
            .set_project_status(first, "archived", "active")
            .await?
    );
    assert!(
        !store
            .set_project_status(first, "archived", "active")
            .await?,
        "the second archive lost the first-writer-wins race"
    );
    assert_eq!(
        store
            .project(first)
            .await?
            .expect("the project stands")
            .status,
        "archived"
    );
    assert!(
        store
            .set_project_status(first, "active", "archived")
            .await?
    );

    // the list face's SQL-scoped rows, re-asserted after the transfer: the
    // successor owns the first row now, the original owner the second
    let visible = store.projects_visible_to(successor, false).await?;
    assert_eq!(
        visible.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![first],
        "the successor sees the transferred row"
    );
    let visible = store.projects_visible_to(owner, false).await?;
    assert_eq!(
        visible.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![second],
        "the original owner keeps the row they still own"
    );
    let visible = store.projects_visible_to(member, false).await?;
    assert_eq!(
        visible.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![second],
        "the member's row is unaffected by the transfer"
    );

    // unknown ids: reads are None, writes lose silently
    let unknown = Uuid::now_v7();
    assert!(store.project(unknown).await?.is_none());
    assert!(
        !store
            .update_project(unknown, "x", "", chrono::Utc::now(), None)
            .await?
    );
    assert!(store.projects_visible_to(unknown, false).await?.is_empty());
    assert!(
        !store
            .set_project_status(unknown, "archived", "active")
            .await?
    );

    postgres.remove(&docker).await;
    Ok(())
}

/// M3-NIT — the take-race in the create path: `Store::create_project`
/// has no existence read in front of it (the ops layer's pre-read is the
/// idempotence path), so a same-id insert hits the primary key and must
/// answer the TYPED `ProjectIdTaken` error — the marker the ops layer
/// maps to 409 — never a generic failure string the faces would map to
/// 500. The standing row is untouched either way.
#[tokio::test(flavor = "multi_thread")]
async fn a_same_id_project_create_answers_the_take_race_error_not_a_failure() -> TestResult {
    let (docker, postgres, store) = boot_store().await?;
    let owner = Uuid::now_v7();
    let id = Uuid::now_v7();
    store
        .create_project(id, "Platform", "the platform work", owner)
        .await?;

    // the store insert has no pre-read: the second create with the same
    // id IS the take-race — the marker, not a 500-shaped failure
    let raced = store
        .create_project(id, "Squatted", "", Uuid::now_v7())
        .await;
    let error = raced.expect_err("a same-id create is the take-race");
    assert!(
        error.downcast_ref::<ProjectIdTaken>().is_some(),
        "the take-race answers the typed marker, got: {error}"
    );
    assert_eq!(
        error.to_string(),
        "the project id is taken by a concurrent create"
    );

    // the standing row is untouched — neither rewritten nor hijacked
    let standing = store.project(id).await?.expect("the project stands");
    assert_eq!(standing.name, "Platform");
    assert_eq!(standing.owner_id, owner);

    postgres.remove(&docker).await;
    Ok(())
}

/// M2-2 — membership: the add is idempotent by the composite primary key
/// — the first writer's row wins and a replayed add returns the existing
/// row unchanged (the M3 replay shape); the remove is absent-tolerant;
/// an unknown project refuses the add (the FK); the same principal
/// joins two projects independently.
#[tokio::test(flavor = "multi_thread")]
async fn member_add_replays_the_existing_row_and_remove_is_absent_tolerant() -> TestResult {
    let (docker, postgres, store) = boot_store().await?;
    let owner = Uuid::now_v7();
    let project = Uuid::now_v7();
    store.create_project(project, "Platform", "", owner).await?;

    let member = Uuid::now_v7();
    let added = store
        .add_project_member(project, member, owner)
        .await
        .expect("the first add creates the row");
    assert_eq!(added.project_id, project);
    assert_eq!(added.principal_id, member);
    assert_eq!(added.added_by, owner);

    // a replayed add — even by another actor — returns the FIRST writer's
    // row, never a duplicate and never a moved timestamp
    let other = Uuid::now_v7();
    let replayed = store
        .add_project_member(project, member, other)
        .await
        .expect("the replayed add answers");
    assert_eq!(replayed, added, "the existing row wins the conflict");
    assert_eq!(
        store.members(project).await?,
        vec![added.clone()],
        "no duplicate row"
    );

    // a second member lists after the first, oldest first
    let second_member = Uuid::now_v7();
    let second_added = store
        .add_project_member(project, second_member, owner)
        .await?;
    assert_eq!(
        store.members(project).await?,
        vec![added, second_added.clone()]
    );

    // the same principal joins another project independently
    let other_project = Uuid::now_v7();
    store
        .create_project(other_project, "Factory", "", owner)
        .await?;
    store
        .add_project_member(other_project, member, owner)
        .await?;
    assert_eq!(store.members(other_project).await?.len(), 1);

    // the remove is absent-tolerant: once true, then the replay is false
    assert!(store.remove_project_member(project, member).await?);
    assert!(
        !store.remove_project_member(project, member).await?,
        "the absent remove is a no-op"
    );
    assert_eq!(store.members(project).await?, vec![second_added]);

    // an unknown project refuses the add — the FK holds the aggregate
    assert!(
        store
            .add_project_member(Uuid::now_v7(), Uuid::now_v7(), owner)
            .await
            .is_err()
    );

    postgres.remove(&docker).await;
    Ok(())
}

/// M2-3 — repository references (ADR-0029 §3): the registration is
/// idempotent by (project, key) — a replay returns the existing row; the
/// same key registers on another project; the remove is absent-tolerant;
/// an unknown project refuses the registration.
#[tokio::test(flavor = "multi_thread")]
async fn repository_references_replay_register_and_remove() -> TestResult {
    let (docker, postgres, store) = boot_store().await?;
    let owner = Uuid::now_v7();
    let project = Uuid::now_v7();
    store.create_project(project, "Platform", "", owner).await?;

    let registered = store
        .add_project_repository(
            project,
            "platform",
            "github",
            Some("AiOverload-io/aioverload-platform"),
            Some("https://github.com/AiOverload-io/aioverload-platform"),
            owner,
        )
        .await
        .expect("the registration creates the row");
    assert_eq!(registered.key, "platform");
    assert_eq!(registered.provider, "github");
    assert_eq!(
        registered.external_ref.as_deref(),
        Some("AiOverload-io/aioverload-platform")
    );
    assert_eq!(
        registered.url.as_deref(),
        Some("https://github.com/AiOverload-io/aioverload-platform")
    );

    // a replayed registration returns the existing row — the reference
    // fields of the first writer stand
    let replayed = store
        .add_project_repository(
            project,
            "platform",
            "github",
            Some("a/different/ref"),
            None,
            owner,
        )
        .await
        .expect("the replayed registration answers");
    assert_eq!(replayed, registered, "the existing row wins the conflict");

    // the same key on another project is a distinct reference — the key
    // is project-scoped
    let other_project = Uuid::now_v7();
    store
        .create_project(other_project, "Factory", "", owner)
        .await?;
    let other = store
        .add_project_repository(other_project, "platform", "github", None, None, owner)
        .await?;
    assert_ne!(other, registered);
    assert_eq!(store.repositories(project).await?, vec![registered]);
    assert_eq!(store.repositories(other_project).await?, vec![other]);

    // the remove is absent-tolerant
    assert!(store.remove_project_repository(project, "platform").await?);
    assert!(
        !store.remove_project_repository(project, "platform").await?,
        "the absent remove is a no-op"
    );
    assert!(store.repositories(project).await?.is_empty());

    // an unknown project refuses the registration
    assert!(
        store
            .add_project_repository(Uuid::now_v7(), "platform", "github", None, None, owner)
            .await
            .is_err()
    );

    postgres.remove(&docker).await;
    Ok(())
}

/// M2-4 — the item filing (ADR-0029 §11): the project's items list
/// oldest-first with today's item shape, another project's items stay
/// apart, the filing read distinguishes an unknown item (`None`) from a
/// legacy unfiled one (`Some(None)`), and an unfiled item keeps today's
/// read shape — the faces still create items unfiled until M4.
#[tokio::test(flavor = "multi_thread")]
async fn filed_items_list_by_project_and_unfiled_items_stay_readable() -> TestResult {
    let (docker, postgres, store) = boot_store().await?;
    let owner = Uuid::now_v7();
    let project_a = Uuid::now_v7();
    let project_b = Uuid::now_v7();
    store
        .create_project(project_a, "Platform", "", owner)
        .await?;
    store
        .create_project(project_b, "Factory", "", owner)
        .await?;

    let epic = insert_item(&store, Some(project_a), "epic", None, "Epic one", owner).await?;
    let story = insert_item(
        &store,
        Some(project_a),
        "story",
        Some(epic),
        "Story one",
        owner,
    )
    .await?;
    let unfiled = insert_item(&store, None, "epic", None, "Legacy epic", owner).await?;

    // the project's items, oldest first, in today's read shape
    let items = store.project_items(project_a).await?;
    assert_eq!(
        items.iter().map(|i| i.id).collect::<Vec<_>>(),
        vec![epic, story]
    );
    assert_eq!(items[0].type_name, "epic");
    assert_eq!(items[1].type_name, "story");
    assert_eq!(items[1].parent_id, Some(epic));
    assert!(items[0].current_pr.is_none());
    assert!(store.project_items(project_b).await?.is_empty());

    // the filing read: filed, unfiled and unknown are three answers
    assert_eq!(store.item_project(epic).await?, Some(Some(project_a)));
    assert_eq!(store.item_project(unfiled).await?, Some(None));
    assert_eq!(store.item_project(Uuid::now_v7()).await?, None);

    // the unfiled item keeps today's read shape (the DTO lifts the filing
    // column in M4)
    let legacy = store.item(unfiled).await?.expect("the item is readable");
    assert_eq!(legacy.title, "Legacy epic");
    assert_eq!(legacy.reporter_id, owner);

    postgres.remove(&docker).await;
    Ok(())
}

/// M2-5 — the attribute resolver (ADR-0029 §4): the Project arm maps to
/// `{owner: [owner_id], members: [...]}` — the owner never among the
/// members, an empty member list on a memberless project — and the
/// WorkItem arm maps to `{owner: [reporter], members: [the filing
/// project's members]}` since the members amendment (ADR-0035 §1, R0 —
/// the item contracts now declare the members arm), an unfiled legacy
/// item resolving an empty member set. Unknown projects, unknown items
/// and unknown kinds resolve `None` (fail closed); a malformed id errors.
/// Both faces' twins are pinned — iam's `AttributeResolver` and the
/// events command face's `OwnerResolver`.
#[tokio::test(flavor = "multi_thread")]
async fn the_resolver_maps_project_and_item_attributes() -> TestResult {
    let (docker, postgres, store) = boot_store().await?;
    let owner = Uuid::now_v7();
    let project = Uuid::now_v7();
    store.create_project(project, "Platform", "", owner).await?;
    let member_one = Uuid::now_v7();
    let member_two = Uuid::now_v7();
    store.add_project_member(project, member_one, owner).await?;
    store.add_project_member(project, member_two, owner).await?;

    let reporter = Uuid::now_v7();
    let item = insert_item(&store, None, "epic", None, "Epic", reporter).await?;

    let owners = WorkitemsOwners::new(store.clone());

    // the HTTP guard's twin (iam's port)
    let resolved = aioverload_iam::resource::AttributeResolver::resolve(
        &owners,
        "Project",
        &project.to_string(),
    )
    .await?
    .expect("the project resolves");
    assert_eq!(
        resolved,
        aioverload_iam::resource::ResourceAttributes {
            owner: vec![owner],
            members: vec![member_one, member_two],
        },
        "the owner arm is the owner, the members arm the member rows"
    );

    // the NATS command face's twin
    let resolved = aioverload_events::command::OwnerResolver::resolve(
        &owners,
        "Project",
        &project.to_string(),
    )
    .await?
    .expect("the project resolves");
    assert_eq!(
        resolved,
        aioverload_events::command::OwnerAttributes {
            owner: vec![owner],
            members: vec![member_one, member_two],
        }
    );

    // the WorkItem arm on an UNFILED item: owner-only, members empty —
    // the empty set can only deny, so the legacy behavior is unchanged
    let resolved = aioverload_iam::resource::AttributeResolver::resolve(
        &owners,
        "WorkItem",
        &item.to_string(),
    )
    .await?
    .expect("the item resolves");
    assert_eq!(resolved.owner, vec![reporter]);
    assert!(
        resolved.members.is_empty(),
        "an unfiled item resolves an empty member set"
    );
    let resolved =
        aioverload_events::command::OwnerResolver::resolve(&owners, "WorkItem", &item.to_string())
            .await?
            .expect("the item resolves");
    assert_eq!(resolved.owner, vec![reporter]);
    assert!(resolved.members.is_empty());

    // the WorkItem arm on a FILED item (ADR-0035 §1, R0): the reporter
    // plus the filing project's members, on both faces' twins
    let filed = insert_item(&store, Some(project), "epic", None, "Filed epic", reporter).await?;
    let resolved = aioverload_iam::resource::AttributeResolver::resolve(
        &owners,
        "WorkItem",
        &filed.to_string(),
    )
    .await?
    .expect("the filed item resolves");
    assert_eq!(resolved.owner, vec![reporter]);
    assert_eq!(
        resolved.members,
        vec![member_one, member_two],
        "the filed item resolves the filing project's members"
    );
    let resolved =
        aioverload_events::command::OwnerResolver::resolve(&owners, "WorkItem", &filed.to_string())
            .await?
            .expect("the filed item resolves");
    assert_eq!(resolved.owner, vec![reporter]);
    assert_eq!(resolved.members, vec![member_one, member_two]);

    // a memberless project resolves with an empty members list — the
    // owner arm is unaffected (the conformance-safe shape)
    let lonely = Uuid::now_v7();
    store.create_project(lonely, "Lonely", "", owner).await?;
    let resolved = aioverload_iam::resource::AttributeResolver::resolve(
        &owners,
        "Project",
        &lonely.to_string(),
    )
    .await?
    .expect("the memberless project resolves");
    assert_eq!(resolved.owner, vec![owner]);
    assert!(resolved.members.is_empty());

    // fail closed: unknown project, unknown item, unknown kind resolve
    // None; a malformed id errors
    let unknown = Uuid::now_v7().to_string();
    assert!(
        aioverload_iam::resource::AttributeResolver::resolve(&owners, "Project", &unknown)
            .await?
            .is_none()
    );
    assert!(
        aioverload_iam::resource::AttributeResolver::resolve(&owners, "WorkItem", &unknown)
            .await?
            .is_none()
    );
    assert!(
        aioverload_iam::resource::AttributeResolver::resolve(&owners, "Deployment", &unknown)
            .await?
            .is_none(),
        "an unknown kind resolves None — the guard denies"
    );
    assert!(
        aioverload_iam::resource::AttributeResolver::resolve(&owners, "Project", "not-a-uuid")
            .await
            .is_err()
    );

    postgres.remove(&docker).await;
    Ok(())
}
