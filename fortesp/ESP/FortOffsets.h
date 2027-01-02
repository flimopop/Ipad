// FortOffsets.h — Fortnite iOS 44.10 (61568780.6.1 / FortniteClient-IOS-Shipping)
// offsets verified against the live iPad14,6 iPadOS 27.0.1 (24A446) build.
// Only the offsets marked [live] are confirmed on device; the rest come from
// the build's own UClass reflection metadata (property offsets).

#ifndef FortOffsets_h
#define FortOffsets_h

#include <stdint.h>

// ---- module globals -------------------------------------------------------
// GWorld lives in the main executable image; offset from the __TEXT load base.
// [live] base 0x104698000 -> 0x119651948 held the live UWorld pointer.
#define OFF_GWORLD_FROM_BASE              0x14fb9948ULL

// ---- UWorld ---------------------------------------------------------------
// [live] UWorld::PersistentLevel  (ULevel*)
#define OFF_WORLD_PERSISTENT_LEVEL        0x38
// [live] UWorld::GameState  (AGameStateBase*, native slot; property list shows
// it at 0x288 on this build)
#define OFF_WORLD_GAMESTATE               0x288
// [live] UWorld::OwningGameInstance  (UGameInstance*)
#define OFF_WORLD_OWNING_GAMEINSTANCE     0x300

// ---- UGameInstance / ULocalPlayer / APlayerController --------------------
// [live] UGameInstance::LocalPlayers  TArray<ULocalPlayer*>
#define OFF_GAMEINSTANCE_LOCALPLAYERS     0x38
// [live] ULocalPlayer::PlayerController  (APlayerController*)
#define OFF_LOCALPLAYER_PLAYERCONTROLLER  0x30
// [live] APlayerController::Player  (APawn*)
#define OFF_PLAYERCONTROLLER_PAWN         0x308
// [live] APlayerController::PlayerState  (APlayerState*)
#define OFF_PLAYERCONTROLLER_PLAYERSTATE  0x270
// [live] APlayerController::PlayerCameraManager  (APlayerCameraManager*)
#define OFF_PLAYERCONTROLLER_CAMERAMANAGER 0x320

// ---- APlayerCameraManager / FMinimalViewInfo ------------------------------
// [live] PlayerCameraManager::CameraCachePrivate (FCameraCacheEntry, size 0x900)
#define OFF_CAMERAMANAGER_CAMERACACHE     0x1550
// [live] PlayerCameraManager::LastFrameCameraCachePrivate
#define OFF_CAMERAMANAGER_LASTCACHE       0x1e50
// FCameraCacheEntry: float TimeStamp (+0x00), pad 12, FMinimalViewInfo POV (+0x10)
#define OFF_CAMERACACHE_POV               0x10
// FMinimalViewInfo (property metadata): Location 0x00 (FVector3d), Rotation
// 0x18 (FRotator3d), FOV 0x30 (float), DesiredFOV 0x34.
#define OFF_POV_LOCATION                  0x00
#define OFF_POV_ROTATION                  0x18
#define OFF_POV_FOV                       0x30
// Bytes needed from CameraCachePrivate base to cover timestamp + POV head.
#define CAMERA_CACHE_READ_SIZE            0x48
#define CAMERA_CACHE_POV_OFFSET           (OFF_CAMERACACHE_POV)

// ---- AGameStateBase -------------------------------------------------------
// [live] AGameStateBase::PlayerArray  TArray<APlayerState*>
#define OFF_GAMESTATE_PLAYERARRAY         0x280

// ---- APlayerState / AFortPlayerState --------------------------------------
// [live] APlayerState::PawnPrivate  (APawn*)
#define OFF_PLAYERSTATE_PAWNPRIVATE       0x2e0
// [live] APlayerState::PlayerNamePrivate  FString (UTF-16 TArray)
#define OFF_PLAYERSTATE_PLAYERNAME        0x2f8
// APlayerState::bIsABot / bIsSpectator / bOnlySpectator byte flags (0x272)
#define OFF_PLAYERSTATE_FLAGS             0x272
// AFortPlayerState::PlayerTeam / PlayerTeamPrivate  (AFortTeamInfo*)
#define OFF_FORTPLAYERSTATE_PLAYERTEAM    0x6a0
#define OFF_FORTPLAYERSTATE_PLAYERTEAMPRIV 0x6a8
// AFortTeamInfo::Team  (uint8 team number)
#define OFF_FORTTEAMINFO_TEAM             0x280

// ---- AActor / APawn / AFortPawn -------------------------------------------
// [live] AActor::RootComponent  (USceneComponent*)
#define OFF_ACTOR_ROOTCOMPONENT           0x1b0
// APawn::PlayerState (back-pointer)
#define OFF_PAWN_PLAYERSTATE              0x288
// AFortPawn::Mesh  (USkeletalMeshComponent*)
#define OFF_FORTPAWN_MESH                 0x2e8
// AFortPawn::bIsDying (bitfield byte)
#define OFF_FORTPAWN_ISDYING              0x708
// AFortPawn::bIsDBNO (bitfield byte)
#define OFF_FORTPAWN_ISDBNO               0x878
// AFortPawn::HealthSet  (UFortHealthSet*)
#define OFF_FORTPAWN_HEALTHSET            0x1478
// AFortPawn::CurrentWeapon
#define OFF_FORTPAWN_CURRENTWEAPON        0x9c8
// AFortPawn::CapsuleRadiusFortPawn / CapsuleHalfHeightFortPawn (float)
#define OFF_FORTPAWN_CAPSULE_RADIUS       0x1ef0
#define OFF_FORTPAWN_CAPSULE_HALFHEIGHT   0x1ef4

// ---- USceneComponent ------------------------------------------------------
// [live] USceneComponent::ComponentToWorld  FTransform (FQuat4d + pad + FVector3d
// + pad + FVector3d, each block 32 bytes on arm64e)
#define OFF_SCENECOMPONENT_CTW            0x1e0
#define OFF_CTW_ROTATION                  0x00   // FQuat4d (4 doubles)
#define OFF_CTW_TRANSLATION               0x20   // FVector3d (3 doubles)
#define OFF_CTW_SCALE                     0x40   // FVector3d (3 doubles)
// USceneComponent::RelativeLocation / RelativeRotation / RelativeScale3D
#define OFF_SCENECOMPONENT_RELLOC         0x138
#define OFF_SCENECOMPONENT_RELROT         0x150
#define OFF_SCENECOMPONENT_RELSCALE       0x168

// ---- UFortHealthSet -------------------------------------------------------
// UFortHealthSet::Health / MaxHealth  (FFortGameplayAttributeData, stride 0x28)
#define OFF_FORTHEALTHSET_HEALTH          0x48
#define OFF_FORTHEALTHSET_MAXHEALTH       0x70

// ---- USkeletalMeshComponent -----------------------------------------------
// CachedComponentSpaceTransforms  TArray<FTransform> (UE5 LWC double transform)
#define OFF_SKINNEDMESH_CACHED_COMP_TRANSFORMS 0x9a8
#define OFF_SKINNEDMESH_CACHED_BONE_TRANSFORMS 0x998

// ---- FRotator / FVector layout notes --------------------------------------
// FVector3d / FRotator3d on this build are 24 bytes (3 doubles).
#define OFF_FVECTOR3D_SIZE                24
#define OFF_FROTATOR3D_SIZE               24

#endif /* FortOffsets_h */
