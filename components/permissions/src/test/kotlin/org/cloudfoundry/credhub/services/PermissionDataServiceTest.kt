package org.cloudfoundry.credhub.services

import com.google.common.collect.Lists.newArrayList
import org.apache.commons.lang3.RandomStringUtils
import org.cloudfoundry.credhub.CredhubTestApp
import org.cloudfoundry.credhub.ErrorMessages
import org.cloudfoundry.credhub.PermissionOperation
import org.cloudfoundry.credhub.PermissionOperation.DELETE
import org.cloudfoundry.credhub.PermissionOperation.READ
import org.cloudfoundry.credhub.PermissionOperation.READ_ACL
import org.cloudfoundry.credhub.PermissionOperation.WRITE
import org.cloudfoundry.credhub.PermissionOperation.WRITE_ACL
import org.cloudfoundry.credhub.audit.CEFAuditRecord
import org.cloudfoundry.credhub.audit.OperationDeviceAction
import org.cloudfoundry.credhub.audit.entities.V2Permission
import org.cloudfoundry.credhub.data.PermissionData
import org.cloudfoundry.credhub.data.PermissionDataService
import org.cloudfoundry.credhub.entity.Credential
import org.cloudfoundry.credhub.entity.ValueCredentialVersionData
import org.cloudfoundry.credhub.exceptions.EntryNotFoundException
import org.cloudfoundry.credhub.repositories.PermissionRepository
import org.cloudfoundry.credhub.requests.PermissionEntry
import org.cloudfoundry.credhub.requests.PermissionsV2Request
import org.cloudfoundry.credhub.utils.DatabaseProfileResolver
import org.hamcrest.CoreMatchers.allOf
import org.hamcrest.CoreMatchers.notNullValue
import org.hamcrest.MatcherAssert.assertThat
import org.hamcrest.Matchers
import org.hamcrest.Matchers.contains
import org.hamcrest.Matchers.containsInAnyOrder
import org.hamcrest.Matchers.hasItem
import org.hamcrest.Matchers.hasProperty
import org.hamcrest.Matchers.not
import org.hamcrest.collection.IsCollectionWithSize.hasSize
import org.hamcrest.core.Is.`is`
import org.hamcrest.core.IsEqual.equalTo
import org.hamcrest.core.IsIterableContaining.hasItems
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assumptions.assumeFalse
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.core.env.Environment
import org.springframework.core.env.Profiles
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.context.junit.jupiter.SpringExtension
import org.springframework.transaction.annotation.Transactional

@ExtendWith(SpringExtension::class)
@ActiveProfiles(value = ["unit-test"], resolver = DatabaseProfileResolver::class)
@SpringBootTest(classes = [CredhubTestApp::class])
@Transactional
class PermissionDataServiceTest {
    @Autowired
    private val subject: PermissionDataService? = null

    @Autowired
    private val credentialDataService: CredentialDataService? = null

    @Autowired
    private val auditRecord: CEFAuditRecord? = null

    @Autowired
    private val permissionRepository: PermissionRepository? = null

    @Autowired
    private val environment: Environment? = null

    private var aces: List<PermissionEntry>? = null
    private var credential: Credential? = null

    @BeforeEach
    fun beforeEach() {
        seedDatabase()
    }

    @Test
    fun getAccessControlList_givenExistingCredentialName_returnsAcl() {
        val accessControlEntries = subject!!.getPermissions(credential!!)

        assertThat<List<PermissionEntry>>(accessControlEntries, hasSize(3))

        assertThat<List<PermissionEntry>>(
            accessControlEntries,
            containsInAnyOrder(
                allOf(
                    hasProperty("actor", equalTo(LUKE)),
                    hasProperty("allowedOperations", hasItems(WRITE)),
                ),
                allOf(
                    hasProperty("actor", equalTo(LEIA)),
                    hasProperty("allowedOperations", hasItems(READ)),
                ),
                allOf(
                    hasProperty("actor", equalTo(HAN_SOLO)),
                    hasProperty(
                        "allowedOperations",
                        hasItems(READ_ACL),
                    ),
                ),
            ),
        )
    }

    @Test
    fun findByPathAndActor_givenAnActorAndPath_returnsPermissionData() {
        val actualPermission = subject!!.findByPathAndActor(CREDENTIAL_NAME, LUKE)
        val expectedPermission = PermissionData(CREDENTIAL_NAME, LUKE, newArrayList(WRITE, DELETE))
        expectedPermission.uuid = actualPermission!!.uuid

        assertThat(
            actualPermission,
            equalTo(expectedPermission),
        )
    }

    @Test
    fun `hasPermission matches grants regardless of path case`() {
        subject!!.savePermissions(
            listOf(
                PermissionEntry(LUKE, "/teama/*", listOf(READ)),
                PermissionEntry(LEIA, "/TeamA/*", listOf(READ)),
            ),
        )

        assertThat(subject.hasPermission(LUKE, "/TeamA/x", READ), `is`(true))
        assertThat(subject.hasPermission(LEIA, "/teama/x", READ), `is`(true))
    }

    @Test
    fun `savePermissions merges into existing entry with different path case`() {
        subject!!.savePermissions(listOf(PermissionEntry(LUKE, "/LIGHTSABER", listOf(READ))))

        val rows = permissionRepository!!.findAll().filter { it.actor == LUKE }
        assertThat(rows, hasSize(1))
        assertThat(rows[0].generateAccessControlOperations(), containsInAnyOrder(WRITE, DELETE, READ))
    }

    @Test
    fun `permissions are found again when the database lowercases their path differently from the JVM`() {
        // U+0130 and a word-final U+03A3 are lowercased differently by the JVM and by some database collations.
        val folder = "/\u0130stanbul"
        val path = "$folder/\u039F\u0394\u039F\u03A3"

        subject!!.savePermissions(listOf(PermissionEntry(LUKE, path, listOf(READ))))
        subject.savePermissions(listOf(PermissionEntry(LUKE, path, listOf(WRITE))))
        subject.savePermissions(listOf(PermissionEntry(LEIA, "$folder/*", listOf(READ))))

        assertThat(permissionRepository!!.findAll().filter { it.path == path }, hasSize(1))
        assertThat(subject.getAllowedOperations(path, LUKE), containsInAnyOrder(READ, WRITE))
        assertThat(subject.findByPathAndActor(path, LUKE), notNullValue())
        assertThat(subject.hasPermission(LUKE, path, READ), `is`(true))
        assertThat(subject.hasPermission(LEIA, path, READ), `is`(true))
    }

    @Test
    fun `findAllPathsByActor returns the lowercased paths the actor can read`() {
        subject!!.savePermissions(listOf(PermissionEntry(LUKE, "/Mixed/Case/*", listOf(READ))))
        subject.savePermissions(listOf(PermissionEntry(LUKE, "/Write/Only", listOf(WRITE))))

        val listedPaths = subject.findAllPathsByActor(LUKE)

        assertThat(listedPaths.contains("/mixed/case/*"), `is`(true))
        assertThat(listedPaths.contains("/write/only"), `is`(false))
    }

    @Test
    fun `findAllPathsByActor lowercases paths the way permission checks do`() {
        // U+0130 becomes an ASCII i in some database collations but not in the JVM.
        // U+212A (Kelvin sign) becomes an ASCII k in the JVM but not in every database collation.
        subject!!.savePermissions(listOf(PermissionEntry(LUKE, "/\u0130stanbul/*", listOf(READ))))
        subject.savePermissions(listOf(PermissionEntry(LUKE, "/\u212Aelvin/*", listOf(READ))))

        val listedPaths = subject.findAllPathsByActor(LUKE)

        assertThat(listedPaths.contains("/istanbul/*"), equalTo(subject.hasPermission(LUKE, "/istanbul/key", READ)))
        assertThat(listedPaths.contains("/kelvin/*"), equalTo(subject.hasPermission(LUKE, "/kelvin/key", READ)))
    }

    @Test
    fun `case-variant rows for one actor pick the exact-case row`() {
        assumeCaseVariantRowsCanBeStored()
        val lowercase = permissionRepository!!.save(PermissionData("/teama/*", LUKE, mutableListOf(READ)))
        val mixedCase = permissionRepository.save(PermissionData("/TeamA/*", LUKE, mutableListOf(WRITE)))

        val actual = subject!!.findByPathAndActor("/TeamA/*", LUKE)

        assertThat(actual, equalTo(mixedCase))
        assertThat(actual, not(equalTo(lowercase)))
    }

    @Test
    fun `case-variant rows for one actor fall back to lowest uuid`() {
        assumeCaseVariantRowsCanBeStored()
        val rows =
            permissionRepository!!.saveAll(
                listOf(
                    PermissionData("/teama/*", LUKE, mutableListOf(READ)),
                    PermissionData("/TeamA/*", LUKE, mutableListOf(WRITE)),
                ),
            )
        val expected = rows.minBy { it.uuid.toString() }

        val actual = subject!!.findByPathAndActor("/TEAMA/*", LUKE)

        assertThat(actual, equalTo(expected))
    }

    @Test
    fun `deletePermissions removes and audits every case variant`() {
        assumeCaseVariantRowsCanBeStored()
        val rows =
            permissionRepository!!.saveAll(
                listOf(
                    PermissionData("/teama/*", LUKE, mutableListOf(READ)),
                    PermissionData("/TeamA/*", LUKE, mutableListOf(WRITE)),
                ),
            )

        subject!!.deletePermissions("/TEAMA/*", LUKE)

        assertThat(permissionRepository.findByPathsAndActorIgnoringCase(listOf("/teama/*"), LUKE), hasSize(0))
        assertThat(
            auditRecord!!.resourceList!!.map { it.resourceId },
            hasItems(rows[0].uuid.toString(), rows[1].uuid.toString()),
        )
    }

    @Test
    fun getAllowedOperations_whenTheCredentialExists_andTheActorHasPermissions_returnsListOfActivePermissions() {
        assertThat(
            subject!!.getAllowedOperations(CREDENTIAL_NAME, LUKE),
            containsInAnyOrder(
                WRITE,
                DELETE,
            ),
        )
    }

    @Test
    fun `getAllowedOperations unions operations across case-variant rows`() {
        assumeCaseVariantRowsCanBeStored()
        permissionRepository!!.save(PermissionData("/teama/*", LUKE, mutableListOf(READ)))
        permissionRepository.save(PermissionData("/TeamA/*", LUKE, mutableListOf(WRITE)))

        assertThat(
            subject!!.getAllowedOperations("/TEAMA/*", LUKE),
            containsInAnyOrder(READ, WRITE),
        )
    }

    @Test
    fun getAllowedOperations_whenTheCredentialExists_andTheActorHasNoPermissions_returnsEmptyList() {
        assertThat(subject!!.getAllowedOperations(CREDENTIAL_NAME, DARTH).size, equalTo(0))
    }

    @Test
    fun getAllowedOperations_whenTheCredentialDoesNotExist_returnsEmptyList() {
        assertThat(subject!!.getAllowedOperations("/unicorn", LEIA).size, equalTo(0))
    }

    @Test
    fun getAccessControlList_whenGivenNonExistentCredentialName_throwsException() {
        try {
            subject!!.getPermissions(Credential(CREDENTIAL_NAME_DOES_NOT_EXIST))
        } catch (enfe: EntryNotFoundException) {
            assertThat(enfe.message, Matchers.equalTo(ErrorMessages.RESOURCE_NOT_FOUND))
        }
    }

    @Test
    fun setAccessControlEntries_whenGivenAnExistingAce_returnsTheAcl() {
        aces = listOf(PermissionEntry(LUKE, CREDENTIAL_NAME, listOf(READ)))

        subject!!.savePermissionsWithLogging(aces)

        val response = subject.getPermissions(credential!!)

        assertThat<List<PermissionEntry>>(
            response,
            containsInAnyOrder(
                allOf(
                    hasProperty("actor", equalTo(LUKE)),
                    hasProperty(
                        "allowedOperations",
                        hasItems(READ, WRITE),
                    ),
                ),
                allOf(
                    hasProperty("actor", equalTo(LEIA)),
                    hasProperty("allowedOperations", hasItems(READ)),
                ),
                allOf(
                    hasProperty("actor", equalTo(HAN_SOLO)),
                    hasProperty(
                        "allowedOperations",
                        hasItems(READ_ACL),
                    ),
                ),
            ),
        )
    }

    @Test
    fun setAccessControlEntries_whenGivenANewAce_returnsTheAcl() {
        val valueCredentialData2 = ValueCredentialVersionData("lightsaber2")
        val credential2 = valueCredentialData2.credential

        credentialDataService!!.save(credential2)
        aces = listOf(PermissionEntry(LUKE, credential2?.name, listOf<PermissionOperation>(READ)))

        subject!!.savePermissionsWithLogging(aces)

        val response = subject.getPermissions(credential2!!)

        val permissionEntry = response[0]

        assertThat<List<PermissionEntry>>(response, hasSize(1))
        assertThat(permissionEntry.actor, equalTo(LUKE))
        assertThat(permissionEntry.allowedOperations, hasSize(1))
        assertThat(permissionEntry.allowedOperations, hasItem(READ))
    }

    @Test
    fun deleteAccessControlEntry_whenGivenExistingCredentialAndActor_deletesTheAce() {
        subject!!.deletePermissions(CREDENTIAL_NAME, LUKE)

        val accessControlList =
            subject
                .getPermissions(credential!!)

        assertThat<List<PermissionEntry>>(accessControlList, hasSize(2))

        assertThat<List<PermissionEntry>>(
            accessControlList,
            not(contains(hasProperty("actor", equalTo(LUKE)))),
        )
    }

    @Test
    fun deleteAccessControlEntry_whenNonExistentResource_returnsFalse() {
        val deleted = subject!!.deletePermissions("/some-thing-that-is-not-here", LUKE)
        assertFalse(deleted)
    }

    @Test
    fun deleteAccessControlEntry_whenNonExistentAce_returnsFalse() {
        val deleted = subject!!.deletePermissions(CREDENTIAL_NAME, DARTH)
        assertFalse(deleted)
    }

    @Test
    fun deletePermissions_addsToAuditRecord() {
        subject!!.deletePermissions(CREDENTIAL_NAME, LUKE)
        assertThat(auditRecord!!.resourceList!![0].resourceName, `is`(CREDENTIAL_NAME))
        assertThat(auditRecord!!.resourceList!![0].resourceId, notNullValue())
    }

    @Test
    fun patchPermissions_addsToAuditRecord() {
        val operations = ArrayList<PermissionOperation>()
        val pathName = randomCredentialPath()
        operations.add(PermissionOperation.READ)

        val permission = PermissionsV2Request()
        permission.path = pathName
        permission.actor = LUKE
        permission.operations = operations

        val permissionData = subject!!.saveV2Permissions(permission)
        assertThat(permissionData.uuid, notNullValue())

        val newOperations = ArrayList<PermissionOperation>()
        newOperations.add(PermissionOperation.WRITE)

        subject.patchPermissions(permissionData.uuid!!.toString(), newOperations)

        assertThat(auditRecord!!.resourceUUID, `is`(permissionData.uuid!!.toString()))
        val requestDetails = auditRecord.requestDetails as V2Permission
        assertThat(requestDetails.operations, containsInAnyOrder(PermissionOperation.WRITE))
        assertThat(requestDetails.operation(), `is`(OperationDeviceAction.PATCH_PERMISSIONS))
    }

    @Test
    fun putPermissions_addsToAuditRecord() {
        val request = PermissionsV2Request()

        val permissions = ArrayList<PermissionEntry>()
        val operations = ArrayList<PermissionOperation>()
        operations.add(PermissionOperation.READ)

        val permissionEntry = PermissionEntry()
        permissionEntry.path = CREDENTIAL_NAME
        permissionEntry.actor = LUKE
        permissionEntry.allowedOperations = operations

        permissions.add(permissionEntry)

        val permissionData = subject!!.savePermissionsWithLogging(permissions)[0]

        val newOperations = ArrayList<PermissionOperation>()
        newOperations.add(PermissionOperation.WRITE)

        request.path = CREDENTIAL_NAME
        request.actor = LUKE
        request.operations = newOperations

        subject.putPermissions(permissionData.uuid!!.toString(), request)

        assertThat(auditRecord!!.resourceName, `is`(CREDENTIAL_NAME))
        val requestDetails = auditRecord.requestDetails as V2Permission
        assertThat(requestDetails.path, `is`(CREDENTIAL_NAME))
        assertThat(requestDetails.actor, `is`(LUKE))
        assertThat(requestDetails.operations, contains(PermissionOperation.WRITE))
        assertThat(requestDetails.operation(), `is`(OperationDeviceAction.PUT_PERMISSIONS))
    }

    @Test
    fun savePermissions_addsToAuditRecord() {
        val permissions = ArrayList<PermissionEntry>()
        val operations = ArrayList<PermissionOperation>()
        operations.add(PermissionOperation.READ)

        val permissionEntry = PermissionEntry()
        permissionEntry.path = CREDENTIAL_NAME
        permissionEntry.actor = LUKE
        permissionEntry.allowedOperations = operations

        permissions.add(permissionEntry)

        subject!!.savePermissionsWithLogging(permissions)

        val resources = auditRecord!!.resourceList

        assertThat(resources?.get(resources.size - 1)?.resourceName, `is`(CREDENTIAL_NAME))
        val requestDetails = auditRecord.requestDetails as V2Permission
        assertThat(requestDetails.path, `is`(CREDENTIAL_NAME))
        assertThat(requestDetails.actor, `is`(LUKE))
    }

    @Test
    fun saveV2Permissions_addsToAuditRecord() {
        val path = randomCredentialPath()
        val permission = PermissionsV2Request()
        val operations = ArrayList<PermissionOperation>()
        operations.add(PermissionOperation.READ)

        permission.path = path
        permission.actor = LUKE
        permission.operations = operations

        subject!!.saveV2Permissions(permission)

        assertThat(auditRecord!!.resourceName, `is`(path))
        val requestDetails = auditRecord.requestDetails as V2Permission
        assertThat(requestDetails.path, `is`(path))
        assertThat(requestDetails.actor, `is`(LUKE))
        assertThat(requestDetails.operation(), `is`(OperationDeviceAction.ADD_PERMISSIONS))
    }

    @Test
    fun deleteV2Permissions_addsToAuditRecord() {
        val request = PermissionsV2Request()

        val operations = mutableListOf(PermissionOperation.READ)

        val credentialName = randomCredentialPath()
        request.path = credentialName
        request.actor = LUKE
        request.operations = operations

        val permissionData = subject!!.saveV2Permissions(request)

        subject.deletePermissions(permissionData.uuid!!)

        assertThat(auditRecord!!.resourceName, `is`(credentialName))
        val requestDetails = auditRecord.requestDetails as V2Permission
        assertThat(requestDetails.path, `is`(credentialName))
        assertThat(requestDetails.actor, `is`(LUKE))
        assertThat(requestDetails.operations, contains(PermissionOperation.READ))
        assertThat(requestDetails.operation(), `is`(OperationDeviceAction.DELETE_PERMISSIONS))
    }

    @Test
    fun getPermissionsByUUID_addsToAuditRecord() {
        val guid = subject!!.savePermissions(listOf(PermissionEntry(LUKE, CREDENTIAL_NAME, newArrayList(WRITE, DELETE))))[0].uuid
        subject.getPermission(guid!!)
        assertThat(auditRecord!!.resourceName, `is`(CREDENTIAL_NAME))
    }

    @Test
    fun hasAclReadPermission_whenActorHasAclRead_returnsTrue() {
        assertThat(
            subject!!.hasPermission(HAN_SOLO, CREDENTIAL_NAME, READ_ACL),
            `is`(true),
        )
    }

    @Test
    fun hasAclReadPermission_whenActorHasReadButNotReadAcl_returnsFalse() {
        assertThat(
            subject!!.hasPermission(LUKE, CREDENTIAL_NAME, READ),
            `is`(false),
        )
    }

    @Test
    fun hasAclReadPermission_whenActorHasNoPermissions_returnsFalse() {
        assertThat(
            subject!!.hasPermission(CHEWIE, CREDENTIAL_NAME, READ),
            `is`(false),
        )
    }

    @Test
    fun hasAclReadPermission_whenCredentialDoesNotExist_returnsFalse() {
        assertThat(
            subject!!.hasPermission(LUKE, CREDENTIAL_NAME_DOES_NOT_EXIST, READ),
            `is`(false),
        )
    }

    @Test
    fun hasAclWritePermission_whenActorHasAclWrite_returnsTrue() {
        assertThat(
            subject!!.hasPermission(HAN_SOLO, CREDENTIAL_NAME, WRITE_ACL),
            `is`(true),
        )
    }

    @Test
    fun hasAclWritePermission_whenActorHasWriteButNotWriteAcl_returnsFalse() {
        assertThat(
            subject!!.hasPermission(LUKE, CREDENTIAL_NAME, WRITE_ACL),
            `is`(false),
        )
    }

    @Test
    fun hasAclWritePermission_whenActorHasNoPermissions_returnsFalse() {
        assertThat(
            subject!!.hasPermission(CHEWIE, CREDENTIAL_NAME, WRITE_ACL),
            `is`(false),
        )
    }

    @Test
    fun hasAclWritePermission_whenCredentialDoesNotExist_returnsFalse() {
        assertThat(
            subject!!.hasPermission(LUKE, CREDENTIAL_NAME_DOES_NOT_EXIST, WRITE_ACL),
            `is`(false),
        )
    }

    @Test
    fun hasReadPermission_whenActorHasRead_returnsTrue() {
        assertThat(
            subject!!.hasPermission(LEIA, CREDENTIAL_NAME, READ),
            `is`(true),
        )
    }

    @Test
    fun hasReadPermission_givenNameWithoutLeadingSlashAndHasRead_returnsTrue() {
        assertThat(
            subject!!.hasPermission(LEIA, CREDENTIAL_NAME, READ),
            `is`(true),
        )
    }

    @Test
    fun hasReadPermission_whenActorHasWriteButNotRead_returnsFalse() {
        assertThat(
            subject!!.hasPermission(LUKE, CREDENTIAL_NAME, READ),
            `is`(false),
        )
    }

    @Test
    fun hasReadPermission_whenActorHasNoPermissions_returnsFalse() {
        assertThat(
            subject!!.hasPermission(CHEWIE, CREDENTIAL_NAME, READ),
            `is`(false),
        )
    }

    @Test
    fun hasCredentialWritePermission_whenActorHasWritePermission_returnsTrue() {
        assertThat(subject!!.hasPermission(LUKE, CREDENTIAL_NAME, WRITE), `is`(true))
    }

    @Test
    fun hasCredentialWritePermission_whenActorOnlyHasOtherPermissions_returnsFalse() {
        assertThat(subject!!.hasPermission(LEIA, CREDENTIAL_NAME, WRITE), `is`(false))
    }

    @Test
    fun hasCredentialWritePermission_whenActorHasNoPermissions_returnsFalse() {
        assertThat(subject!!.hasPermission(DARTH, CREDENTIAL_NAME, WRITE), `is`(false))
    }

    @Test
    fun hasCredentialDeletePermission_whenActorHasDeletePermission_returnsTrue() {
        assertThat(subject!!.hasPermission(LUKE, CREDENTIAL_NAME, DELETE), `is`(true))
    }

    @Test
    fun hasCredentialDeletePermission_whenActorOnlyHasOtherPermissions_returnsFalse() {
        assertThat(subject!!.hasPermission(LEIA, CREDENTIAL_NAME, DELETE), `is`(false))
    }

    @Test
    fun hasCredentialDeletePermission_whenActorHasNoPermissions_returnsFalse() {
        assertThat(subject!!.hasPermission(DARTH, CREDENTIAL_NAME, DELETE), `is`(false))
    }

    @Test
    fun hasReadPermission_whenCredentialDoesNotExist_returnsFalse() {
        assertThat(
            subject!!.hasPermission(LUKE, CREDENTIAL_NAME_DOES_NOT_EXIST, READ),
            `is`(false),
        )
    }

    @Test
    fun hasNoPermissions_whenCredentialHasPermissions_returnsFalse() {
        assertThat(subject!!.hasNoDefinedAccessControl(CREDENTIAL_NAME), `is`(false))
    }

    @Test
    fun hasNoPermissions_whenCredentialDoesNotExist_returnsFalse() {
        assertThat(subject!!.hasNoDefinedAccessControl(CREDENTIAL_NAME_DOES_NOT_EXIST), `is`(false))
    }

    @Test
    fun hasNoPermissions_whenCredentialHasNoPermissions_returnsTrue() {
        assertThat(subject!!.hasNoDefinedAccessControl(NO_ACCESS_CREDENTIAL_NAME), `is`(true))
    }

    // MySQL's unique index on (path, actor) uses a case-insensitive collation, so it rejects rows whose paths differ only in case.
    private fun assumeCaseVariantRowsCanBeStored() {
        assumeFalse(
            environment!!.acceptsProfiles(Profiles.of("unit-test-mysql")),
            "MySQL's unique index rejects paths that differ only in case",
        )
    }

    private fun seedDatabase() {
        val valueCredentialData = ValueCredentialVersionData(CREDENTIAL_NAME)
        credential = valueCredentialData.credential
        this.credential = credentialDataService!!.save(this.credential)

        val noAccessValueCredentialData = ValueCredentialVersionData(NO_ACCESS_CREDENTIAL_NAME)
        val noAccessValueCredential = noAccessValueCredentialData.credential
        credentialDataService.save(noAccessValueCredential)

        subject!!.savePermissionsWithLogging(listOf(PermissionEntry(LUKE, CREDENTIAL_NAME, newArrayList(WRITE, DELETE))))
        subject.savePermissionsWithLogging(listOf(PermissionEntry(LEIA, CREDENTIAL_NAME, listOf(READ))))
        subject.savePermissionsWithLogging(listOf(PermissionEntry(HAN_SOLO, CREDENTIAL_NAME, newArrayList(READ_ACL, WRITE_ACL))))
    }

    private fun randomCredentialPath(): String = "/" + RandomStringUtils.insecure().nextAlphanumeric(50)

    companion object {
        private val CREDENTIAL_NAME = "/lightsaber"
        private val CREDENTIAL_NAME_DOES_NOT_EXIST = "/this/credential/does/not/exist"

        private val LUKE = "Luke"
        private val LEIA = "Leia"
        private val HAN_SOLO = "HansSolo"
        private val DARTH = "Darth"
        private val CHEWIE = "Chewie"
        private val NO_ACCESS_CREDENTIAL_NAME = "Alderaan"
    }
}
