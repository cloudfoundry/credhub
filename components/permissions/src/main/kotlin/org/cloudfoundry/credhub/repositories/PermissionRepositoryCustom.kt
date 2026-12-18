package org.cloudfoundry.credhub.repositories

import org.cloudfoundry.credhub.data.PermissionData

interface PermissionRepositoryCustom {
    fun findByPathsAndActorIgnoringCase(
        paths: List<String>,
        actor: String,
    ): List<PermissionData>
}
