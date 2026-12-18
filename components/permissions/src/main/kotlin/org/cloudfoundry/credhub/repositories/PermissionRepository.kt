package org.cloudfoundry.credhub.repositories

import org.cloudfoundry.credhub.data.PermissionData
import org.springframework.context.annotation.Profile
import org.springframework.data.jpa.repository.JpaRepository
import org.springframework.data.jpa.repository.Query
import java.util.UUID

@Profile("!stub-repositories")
interface PermissionRepository :
    JpaRepository<PermissionData, UUID>,
    PermissionRepositoryCustom {
    @Query(value = "select * from permission where lower(path) = lower(?1)", nativeQuery = true)
    fun findAllByPathIgnoringCase(path: String): List<PermissionData>

    fun findByUuid(uuid: UUID): PermissionData?

    @Query(value = "select lower(path) from permission where read_permission = TRUE and actor = ?1", nativeQuery = true)
    fun findAllLowercasePathsForActorWithReadPermission(actor: String): List<String>
}
