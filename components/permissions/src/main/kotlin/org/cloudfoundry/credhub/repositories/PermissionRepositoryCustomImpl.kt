package org.cloudfoundry.credhub.repositories

import jakarta.persistence.EntityManager
import jakarta.persistence.PersistenceContext
import org.cloudfoundry.credhub.data.PermissionData

class PermissionRepositoryCustomImpl : PermissionRepositoryCustom {
    @PersistenceContext
    private lateinit var entityManager: EntityManager

    // The database lowercases both the stored and the requested paths, so that one set of
    // case-mapping rules decides whether they are equal. Lowercasing the requested paths in
    // the JVM instead can disagree with lower(path) for some characters and collations.
    override fun findByPathsAndActorIgnoringCase(
        paths: List<String>,
        actor: String,
    ): List<PermissionData> {
        if (paths.isEmpty()) {
            return emptyList()
        }

        val requestedPaths = paths.indices.joinToString(", ") { "lower(?${it + 1})" }
        val actorPosition = paths.size + 1
        val query =
            entityManager.createNativeQuery(
                "select * from permission where lower(path) IN ($requestedPaths) AND actor = ?$actorPosition",
                PermissionData::class.java,
            )
        paths.forEachIndexed { index, path -> query.setParameter(index + 1, path) }
        query.setParameter(actorPosition, actor)

        @Suppress("UNCHECKED_CAST")
        return query.resultList as List<PermissionData>
    }
}
