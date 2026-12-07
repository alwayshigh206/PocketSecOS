#pragma once

// Keep the card mounted while multiple operations on the main loop hold files open.
class MountedCard {
public:
    MountedCard();
    ~MountedCard();
    MountedCard(const MountedCard&) = delete;
    MountedCard& operator=(const MountedCard&) = delete;

    const bool ready;
};
